package com.paymentcryptography.ui

import com.paymentcryptography.shared.ClearKeyMaterial
import com.paymentcryptography.shared.EmulatorCapabilities
import com.paymentcryptography.shared.EmulatorCapability
import com.paymentcryptography.shared.EmulatorStatus
import com.paymentcryptography.shared.RequestLogDetail
import com.paymentcryptography.shared.RequestLogList
import com.paymentcryptography.shared.RequestLogSummary
import io.ktor.http.encodeURLPathPart
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.contentOrNull
import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.request.get
import io.ktor.client.request.delete
import io.ktor.client.request.header
import io.ktor.client.request.parameter
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.contentType
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject

class KtorHsmApiClient(
    baseUrl: String,
    private val adminToken: String,
    private val client: HttpClient = HttpClient(CIO) { expectSuccess = false },
) : HsmGateway {

    private val rootUrl = baseUrl.trimEnd('/')
    private val json = Json { ignoreUnknownKeys = true }
    private val prettyPrinter = Json { prettyPrint = true }

    override suspend fun fetchStatus(): EmulatorStatus =
        getAdmin("/_emulator/status").decode()

    override suspend fun fetchCapabilities(): List<EmulatorCapability> =
        getAdmin("/_emulator/capabilities").decode<EmulatorCapabilities>().capabilities

    override suspend fun fetchKeyCount(): Int {
        val response = client.post(rootUrl) {
            header("X-Amz-Target", "PaymentCryptographyControlPlane.ListKeys")
            contentType(ContentType("application", "x-amz-json-1.0"))
            setBody("{}")
        }
        val body = response.requireSuccess()
        return json.parseToJsonElement(body).jsonObject.getValue("Keys").jsonArray.size
    }

    override suspend fun listKeys(): List<KeyRow> {
        val body = awsControl("ListKeys", "{}")
        return json.parseToJsonElement(body).jsonObject.getValue("Keys").jsonArray
            .map { parseKeyRow(it.jsonObject, origin = "") }
    }

    override suspend fun getKeyDetail(keyArn: String): KeyDetail {
        val body = awsControl("GetKey", """{"KeyIdentifier":${quote(keyArn)}}""")
        val key = json.parseToJsonElement(body).jsonObject.getValue("Key").jsonObject
        return KeyDetail(parseKeyRow(key, origin = key["KeyOrigin"]?.jsonPrimitive?.contentOrNull ?: ""), prettyJson(key))
    }

    override suspend fun clearKeyMaterial(keyIdentifier: String, reveal: Boolean): ClearKeyMaterial {
        val response = client.get("$rootUrl/_emulator/keys/${keyIdentifier.encodeURLPathPart()}/material") {
            adminHeaders()
            if (reveal) parameter("reveal", true)
        }
        return response.requireSuccess().decode()
    }

    override suspend fun keyLifecycle(operation: String, keyArn: String): KeyDetail {
        val body = awsControl(operation, """{"KeyIdentifier":${quote(keyArn)}}""")
        val key = json.parseToJsonElement(body).jsonObject.getValue("Key").jsonObject
        return KeyDetail(parseKeyRow(key, origin = key["KeyOrigin"]?.jsonPrimitive?.contentOrNull ?: ""), prettyJson(key))
    }

    override suspend fun createKey(form: CreateKeyForm): KeyDetail {
        val request = buildJsonObject {
            put("Exportable", form.exportable)
            put("Enabled", form.enabled)
            putJsonObject("KeyAttributes") {
                put("KeyAlgorithm", form.algorithm)
                put("KeyClass", "SYMMETRIC_KEY")
                put("KeyUsage", form.usage)
                putJsonObject("KeyModesOfUse") {
                    MODE_LABELS.keys.forEach { mode -> put(mode, mode in form.modes) }
                }
            }
        }
        val body = awsControl("CreateKey", request.toString())
        val key = json.parseToJsonElement(body).jsonObject.getValue("Key").jsonObject
        return KeyDetail(parseKeyRow(key, origin = key["KeyOrigin"]?.jsonPrimitive?.contentOrNull ?: ""), prettyJson(key))
    }

    override suspend fun importClearKey(request: com.paymentcryptography.shared.ImportClearKeyRequest): String {
        val response = client.post("$rootUrl/_emulator/keys/import-clear") {
            adminHeaders()
            contentType(ContentType.Application.Json)
            setBody(json.encodeToString(com.paymentcryptography.shared.ImportClearKeyRequest.serializer(), request))
        }
        return json.parseToJsonElement(response.requireSuccess()).jsonObject.getValue("keyArn").jsonPrimitive.content
    }

    override suspend fun keyAliases(keyArn: String): List<String> {
        val body = awsControl("ListAliases", "{}")
        return json.parseToJsonElement(body).jsonObject.getValue("Aliases").jsonArray
            .map { it.jsonObject }
            .filter { it["KeyArn"]?.jsonPrimitive?.contentOrNull == keyArn }
            .map { it.getValue("AliasName").jsonPrimitive.content }
    }

    override suspend fun createAlias(alias: String, keyArn: String) {
        awsControl("CreateAlias", """{"AliasName":${quote(alias)},"KeyArn":${quote(keyArn)}}""")
    }

    override suspend fun deleteAlias(alias: String) {
        awsControl("DeleteAlias", """{"AliasName":${quote(alias)}}""")
    }

    override suspend fun keyTags(keyArn: String): Map<String, String> {
        val body = awsControl("ListTagsForResource", """{"ResourceArn":${quote(keyArn)}}""")
        return json.parseToJsonElement(body).jsonObject.getValue("Tags").jsonArray
            .map { it.jsonObject }
            .associate { it.getValue("Key").jsonPrimitive.content to it.getValue("Value").jsonPrimitive.content }
    }

    override suspend fun tagKey(keyArn: String, key: String, value: String) {
        awsControl("TagResource", """{"ResourceArn":${quote(keyArn)},"Tags":[{"Key":${quote(key)},"Value":${quote(value)}}]}""")
    }

    override suspend fun untagKey(keyArn: String, key: String) {
        awsControl("UntagResource", """{"ResourceArn":${quote(keyArn)},"TagKeys":[${quote(key)}]}""")
    }

    override suspend fun runDataOperation(
        method: DataOperationCall,
        requestJson: String,
        primaryField: String,
        primaryLabel: String,
    ): OperationResult {
        val path = when (method) {
            is DataOperationCall.KeyPath -> "/keys/${method.keyArn.encodeURLPathPart()}/${method.operation}"
            is DataOperationCall.Path -> method.path
        }
        val response = client.post("$rootUrl$path") {
            contentType(ContentType.Application.Json)
            // Capture a crypto trace for UI-run operations (loopback + admin token).
            adminHeaders()
            header("X-Hsm-Trace", "true")
            setBody(requestJson)
        }
        val body = response.bodyAsText()
        val parsed = runCatching { json.parseToJsonElement(body).jsonObject }.getOrNull()
        val primary = if (primaryField.isNotEmpty()) parsed?.get(primaryField)?.jsonPrimitive?.contentOrNull ?: "" else ""
        val errorType = if (response.status.value >= 400) parsed?.get("__type")?.jsonPrimitive?.contentOrNull else null
        return OperationResult(
            requestId = response.headers["X-Hsm-Request-Id"],
            primaryLabel = primaryLabel,
            primaryValue = primary,
            requestJson = reformat(requestJson),
            responseJson = reformat(body),
            httpStatus = response.status.value,
            errorType = errorType,
        )
    }

    private fun reformat(raw: String): String =
        runCatching { prettyPrinter.encodeToString(kotlinx.serialization.json.JsonElement.serializer(), json.parseToJsonElement(raw)) }
            .getOrDefault(raw)

    override suspend fun fetchRequests(): List<RequestLogSummary> =
        getAdmin("/_emulator/requests").decode<RequestLogList>().requests

    override suspend fun fetchRequest(requestId: String, reveal: Boolean): RequestLogDetail {
        val response = client.get("$rootUrl/_emulator/requests/$requestId") {
            adminHeaders()
            if (reveal) parameter("reveal", true)
        }
        return response.requireSuccess().decode()
    }

    override suspend fun fetchCryptoTrace(requestId: String, reveal: Boolean): com.paymentcryptography.shared.CryptoTrace? {
        val response = client.get("$rootUrl/_emulator/requests/${requestId.encodeURLPathPart()}/trace") {
            adminHeaders()
            if (reveal) parameter("reveal", true)
        }
        if (response.status.value == 404) return null
        return response.requireSuccess().decode()
    }

    override suspend fun clearRequests() {
        client.delete("$rootUrl/_emulator/requests") { adminHeaders() }.requireSuccess()
    }

    override fun close() = client.close()

    private suspend fun awsControl(operation: String, body: String): String {
        val response = client.post(rootUrl) {
            header("X-Amz-Target", "PaymentCryptographyControlPlane.$operation")
            contentType(ContentType("application", "x-amz-json-1.0"))
            setBody(body)
        }
        return response.requireSuccess()
    }

    private fun parseKeyRow(key: JsonObject, origin: String): KeyRow {
        val attributes = key.getValue("KeyAttributes").jsonObject
        val modes = attributes.getValue("KeyModesOfUse").jsonObject
        val modeNames = MODE_LABELS.filter { (field, _) -> modes[field]?.jsonPrimitive?.boolean == true }
            .map { it.value }
        return KeyRow(
            keyArn = key.getValue("KeyArn").jsonPrimitive.content,
            algorithm = attributes.getValue("KeyAlgorithm").jsonPrimitive.content,
            keyClass = attributes.getValue("KeyClass").jsonPrimitive.content,
            usage = attributes.getValue("KeyUsage").jsonPrimitive.content,
            modes = modeNames,
            state = key["KeyState"]?.jsonPrimitive?.contentOrNull ?: "CREATE_COMPLETE",
            enabled = key["Enabled"]?.jsonPrimitive?.boolean ?: false,
            exportable = key["Exportable"]?.jsonPrimitive?.boolean ?: false,
            origin = origin,
            keyCheckValue = key["KeyCheckValue"]?.jsonPrimitive?.contentOrNull ?: "",
        )
    }

    private fun prettyJson(element: JsonObject): String = prettyPrinter.encodeToString(
        kotlinx.serialization.json.JsonElement.serializer(), element,
    )

    private fun quote(value: String): String = prettyPrinter.encodeToString(String.serializer(), value)

    private suspend fun getAdmin(path: String): String {
        val response = client.get(rootUrl + path) {
            adminHeaders()
        }
        return response.requireSuccess()
    }

    private fun io.ktor.client.request.HttpRequestBuilder.adminHeaders() {
        header("X-Hsm-Admin-Token", adminToken)
        header("X-Hsm-Client", "ui")
    }

    private suspend fun HttpResponse.requireSuccess(): String {
        val body = bodyAsText()
        if (status.value !in 200..299) {
            throw IllegalStateException("Emulator request failed with HTTP ${status.value}: $body")
        }
        return body
    }

    private inline fun <reified T> String.decode(): T = json.decodeFromString(this)

    private companion object {
        val MODE_LABELS = linkedMapOf(
            "Encrypt" to "Encrypt", "Decrypt" to "Decrypt", "Wrap" to "Wrap", "Unwrap" to "Unwrap",
            "Generate" to "Generate", "Verify" to "Verify", "Sign" to "Sign",
            "DeriveKey" to "DeriveKey", "NoRestrictions" to "NoRestrictions",
        )
    }
}
