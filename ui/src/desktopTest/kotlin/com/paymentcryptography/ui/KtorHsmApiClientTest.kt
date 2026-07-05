package com.paymentcryptography.ui

import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class KtorHsmApiClientTest {

    @Test
    fun `client uses admin token and AWS target for overview requests`() = runBlocking {
        val requests = mutableListOf<Pair<String, String?>>()
        val engine = MockEngine { request ->
            requests += request.url.encodedPath to
                (request.headers["X-Hsm-Admin-Token"] ?: request.headers["X-Amz-Target"])
            val body = when (request.url.encodedPath) {
                "/_emulator/status" -> STATUS_JSON
                "/_emulator/capabilities" -> CAPABILITIES_JSON
                "" -> KEYS_JSON
                else -> error("Unexpected path: ${request.url.encodedPath}")
            }
            respond(
                content = body,
                status = HttpStatusCode.OK,
                headers = headersOf(HttpHeaders.ContentType, "application/json"),
            )
        }
        val gateway = KtorHsmApiClient(
            baseUrl = "http://localhost:8080/",
            adminToken = "test-token",
            client = HttpClient(engine),
        )

        assertEquals(8080, gateway.fetchStatus().port)
        assertEquals("control-plane", gateway.fetchCapabilities().single().id)
        assertEquals(2, gateway.fetchKeyCount())
        assertEquals(
            listOf<Pair<String, String?>>(
                "/_emulator/status" to "test-token",
                "/_emulator/capabilities" to "test-token",
                "" to "PaymentCryptographyControlPlane.ListKeys",
            ),
            requests,
        )

        gateway.close()
    }

    @Test
    fun `request log calls stay on emulator admin API and opt in to reveal`() = runBlocking {
        val requests = mutableListOf<Triple<String, String, String?>>()
        val engine = MockEngine { request ->
            requests += Triple(
                request.method.value,
                request.url.encodedPath,
                request.url.parameters["reveal"],
            )
            val body = when {
                request.url.encodedPath == "/_emulator/requests" && request.method.value == "GET" -> REQUEST_LIST_JSON
                request.url.encodedPath.endsWith("/request-1") -> REQUEST_DETAIL_JSON
                request.url.encodedPath == "/_emulator/requests" && request.method.value == "DELETE" -> """{"deleted":true}"""
                else -> error("Unexpected request: ${request.method.value} ${request.url}")
            }
            assertEquals("test-token", request.headers["X-Hsm-Admin-Token"])
            respond(body, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
        }
        val gateway = KtorHsmApiClient(
            baseUrl = "http://localhost:8080",
            adminToken = "test-token",
            client = HttpClient(engine),
        )

        assertEquals("request-1", gateway.fetchRequests().single().requestId)
        assertTrue(gateway.fetchRequest("request-1", reveal = true).revealed)
        gateway.clearRequests()
        assertEquals(
            listOf(
                Triple("GET", "/_emulator/requests", null),
                Triple("GET", "/_emulator/requests/request-1", "true"),
                Triple("DELETE", "/_emulator/requests", null),
            ),
            requests,
        )
        gateway.close()
    }

    private companion object {
        const val STATUS_JSON = """
            {
              "running": true,
              "serviceName": "Payment Cryptography",
              "platform": "JVM",
              "port": 8080,
              "securityProvider": "BC",
              "aesZeroKeyKcv": "C6A13B"
            }
        """
        const val CAPABILITIES_JSON = """
            {
              "capabilities": [{
                "id": "control-plane",
                "title": "Key management",
                "area": "Control plane",
                "support": "SUPPORTED",
                "summary": "Manage payment cryptographic keys.",
                "operations": ["CreateKey"]
              }]
            }
        """
        const val KEYS_JSON = """{"Keys":[{"KeyArn":"one"},{"KeyArn":"two"}]}"""
        const val REQUEST_LIST_JSON = """
            {"requests":[{
              "requestId":"request-1","timestampMillis":1,"plane":"CONTROL","operation":"ListKeys",
              "method":"POST","path":"/","statusCode":200,"durationMillis":2,"clientType":"UI"
            }]}
        """
        const val REQUEST_DETAIL_JSON = """
            {"summary":{
              "requestId":"request-1","timestampMillis":1,"plane":"CONTROL","operation":"ListKeys",
              "method":"POST","path":"/","statusCode":200,"durationMillis":2,"clientType":"UI"
            },"requestBody":"{ }","responseBody":"{\"Keys\":[]}","revealed":true}
        """
    }
}
