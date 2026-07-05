package com.paymentcryptography.ui

import com.paymentcryptography.shared.EmulatorCapabilities
import com.paymentcryptography.shared.EmulatorCapability
import com.paymentcryptography.shared.EmulatorStatus
import com.paymentcryptography.shared.RequestLogDetail
import com.paymentcryptography.shared.RequestLogList
import com.paymentcryptography.shared.RequestLogSummary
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
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject

class KtorHsmApiClient(
    baseUrl: String,
    private val adminToken: String,
    private val client: HttpClient = HttpClient(CIO) { expectSuccess = false },
) : HsmGateway {

    private val rootUrl = baseUrl.trimEnd('/')
    private val json = Json { ignoreUnknownKeys = true }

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

    override suspend fun fetchRequests(): List<RequestLogSummary> =
        getAdmin("/_emulator/requests").decode<RequestLogList>().requests

    override suspend fun fetchRequest(requestId: String, reveal: Boolean): RequestLogDetail {
        val response = client.get("$rootUrl/_emulator/requests/$requestId") {
            adminHeaders()
            if (reveal) parameter("reveal", true)
        }
        return response.requireSuccess().decode()
    }

    override suspend fun clearRequests() {
        client.delete("$rootUrl/_emulator/requests") { adminHeaders() }.requireSuccess()
    }

    override fun close() = client.close()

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
}
