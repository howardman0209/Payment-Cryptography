package com.paymentcryptography.shared.server

import com.paymentcryptography.shared.RequestClientType
import com.paymentcryptography.shared.RequestPlane
import io.ktor.http.content.ByteArrayContent
import io.ktor.http.content.OutgoingContent
import io.ktor.http.content.TextContent
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.createApplicationPlugin
import io.ktor.server.application.hooks.ResponseBodyReadyForSend
import io.ktor.server.application.install
import io.ktor.server.request.httpMethod
import io.ktor.server.request.path
import io.ktor.server.response.header
import io.ktor.util.AttributeKey
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readRemaining
import kotlinx.io.readByteArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.util.UUID
import kotlin.time.TimeSource

fun Application.installRequestObserver(repository: RequestLogRepository) {
    install(createRequestObserver(repository))
}

private fun createRequestObserver(repository: RequestLogRepository) = createApplicationPlugin("RequestObserver") {
    onCall { call ->
        if (!call.isObservableRequest()) return@onCall
        val requestId = UUID.randomUUID().toString()
        call.attributes.put(
            ObservationKey,
            Observation(
                requestId = requestId,
                timestampMillis = System.currentTimeMillis(),
                startedAt = TimeSource.Monotonic.markNow(),
            )
        )
        call.response.header(REQUEST_ID_HEADER, requestId)
    }

    onCallReceive { call ->
        if (!call.attributes.contains(ObservationKey)) return@onCallReceive
        transformBody { body ->
            val bytes = body.readRemaining().readByteArray()
            call.attributes[ObservationKey].requestBody = bytes
            ByteReadChannel(bytes)
        }
    }

    on(ResponseBodyReadyForSend) { call, body ->
        val observation = call.attributes.getOrNull(ObservationKey) ?: return@on
        val responseBytes = body.toByteArrayOrNull()
        val path = call.request.path()
        val amzTarget = call.request.headers["X-Amz-Target"]
        val statusCode = body.status?.value ?: call.response.status()?.value ?: 200
        val requestBody = observation.requestBody
        runCatching {
            repository.record(
                CapturedRequest(
                    requestId = observation.requestId,
                    timestampMillis = observation.timestampMillis,
                    plane = if (path == "/") RequestPlane.CONTROL else RequestPlane.DATA,
                    operation = operationFor(path, amzTarget),
                    method = call.request.httpMethod.value,
                    path = path,
                    amzTarget = amzTarget,
                    statusCode = statusCode,
                    durationMillis = observation.startedAt.elapsedNow().inWholeMilliseconds,
                    errorType = responseBytes.errorType(statusCode),
                    clientType = if (call.request.headers["X-Hsm-Client"] == "ui") {
                        RequestClientType.UI
                    } else {
                        RequestClientType.EXTERNAL
                    },
                    keyIdentifiers = keyIdentifiers(path, requestBody),
                    requestHeaders = call.sanitizedRequestHeaders(),
                    requestBody = requestBody,
                    responseBody = responseBytes,
                )
            )
        }.onFailure { error ->
            System.err.println("Request observation failed for ${observation.requestId}: ${error.stackTraceToString()}")
        }
    }
}

private fun ApplicationCall.isObservableRequest(): Boolean {
    val path = request.path()
    return path != "/healthz" && !path.startsWith("/_emulator")
}

private fun ApplicationCall.sanitizedRequestHeaders(): Map<String, String> = request.headers.entries()
    .filterNot { (name) -> name.equals("Authorization", true) || name.equals("X-Hsm-Admin-Token", true) }
    .associate { (name, values) -> name to values.joinToString(", ") }

private fun OutgoingContent.toByteArrayOrNull(): ByteArray? = when (this) {
    is TextContent -> text.encodeToByteArray()
    is ByteArrayContent -> bytes()
    else -> null
}

private fun ByteArray?.errorType(statusCode: Int): String? {
    if (statusCode < 400 || this == null) return null
    return runCatching {
        com.paymentcryptography.shared.controlplane.AwsJson.parseToJsonElement(decodeToString())
            .jsonObject["__type"]?.jsonPrimitive?.content
    }.getOrNull()
}

private fun operationFor(path: String, amzTarget: String?): String =
    amzTarget?.substringAfterLast('.') ?: when {
        path.endsWith("/encrypt") -> "EncryptData"
        path.endsWith("/decrypt") -> "DecryptData"
        path.endsWith("/reencrypt") -> "ReEncryptData"
        path == "/mac/generate" -> "GenerateMac"
        path == "/mac/verify" -> "VerifyMac"
        path == "/pindata/generate" -> "GeneratePinData"
        path == "/pindata/verify" -> "VerifyPinData"
        path == "/pindata/translate" -> "TranslatePinData"
        path == "/cardvalidationdata/generate" -> "GenerateCardValidationData"
        path == "/cardvalidationdata/verify" -> "VerifyCardValidationData"
        else -> "UnknownOperation"
    }

private fun keyIdentifiers(path: String, requestBody: ByteArray?): List<String> {
    val identifiers = buildSet {
        if (path.startsWith("/keys/")) add(path.removePrefix("/keys/").substringBefore('/'))
        requestBody?.decodeToString()?.let { body ->
            KEY_IDENTIFIER_PATTERN.findAll(body).forEach { add(it.groupValues[1]) }
        }
    }
    return identifiers.toList()
}

private class Observation(
    val requestId: String,
    val timestampMillis: Long,
    val startedAt: TimeSource.Monotonic.ValueTimeMark,
) {
    var requestBody: ByteArray? = null
}

/** The request id assigned by the observer for this call, if it is being observed. */
fun ApplicationCall.currentRequestId(): String? = attributes.getOrNull(ObservationKey)?.requestId

private val ObservationKey = AttributeKey<Observation>("RequestObservation")
private val KEY_IDENTIFIER_PATTERN = Regex(""""[A-Za-z]*KeyIdentifier"\s*:\s*"([^"]+)"""")
const val REQUEST_ID_HEADER = "X-Hsm-Request-Id"
