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

    @Test
    fun `parses AWS ListKeys GetKey and admin clear-key material`() = runBlocking {
        val engine = MockEngine { request ->
            val body = when {
                request.url.encodedPath == "" && request.headers["X-Amz-Target"]?.endsWith("ListKeys") == true -> LIST_KEYS_JSON
                request.url.encodedPath == "" && request.headers["X-Amz-Target"]?.endsWith("GetKey") == true -> GET_KEY_JSON
                request.url.encodedPath.endsWith("/material") -> MATERIAL_JSON
                else -> error("Unexpected: ${request.url}")
            }
            respond(body, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
        }
        val gateway = KtorHsmApiClient("http://localhost:8080", "test-token", HttpClient(engine))

        val keys = gateway.listKeys()
        assertEquals(1, keys.size)
        assertEquals("AES_128", keys[0].algorithm)
        assertEquals(listOf("Encrypt", "Decrypt"), keys[0].modes)
        assertEquals("4F713B", keys[0].keyCheckValue)

        val detail = gateway.getKeyDetail("arn/one")
        assertEquals("AWS_PAYMENT_CRYPTOGRAPHY", detail.key.origin)
        assertTrue(detail.awsJson.contains("KeyArn"))

        val material = gateway.clearKeyMaterial("arn/one", reveal = true)
        assertTrue(material.revealed)
        assertEquals("00112233445566778899AABBCCDDEEFF", material.clearKey.rawValue)
        gateway.close()
    }

    @Test
    fun `createKey builds AWS body and importClearKey posts to the admin endpoint`() = runBlocking {
        var createBody: String? = null
        var importPath: String? = null
        val engine = MockEngine { request ->
            when {
                request.headers["X-Amz-Target"]?.endsWith("CreateKey") == true -> {
                    createBody = String((request.body as io.ktor.http.content.TextContent).bytes())
                    respond(GET_KEY_JSON, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                }
                request.url.encodedPath.endsWith("/import-clear") -> {
                    importPath = request.url.encodedPath
                    respond("""{"keyArn":"arn/imported","keyAlgorithm":"AES_128","keyUsage":"x","keyCheckValue":"A","keyCheckValueAlgorithm":"CMAC","exportable":true,"oddParity":false}""",
                        HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                }
                else -> error("Unexpected: ${request.url}")
            }
        }
        val gateway = KtorHsmApiClient("http://localhost:8080", "test-token", HttpClient(engine))

        val created = gateway.createKey(CreateKeyForm("AES_128", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", setOf("Encrypt", "Decrypt"), true, true))
        assertEquals("AES_128", created.key.algorithm)
        assertTrue(createBody!!.contains("\"KeyAlgorithm\":\"AES_128\""))
        assertTrue(createBody!!.contains("\"Encrypt\":true"))
        assertTrue(createBody!!.contains("\"Sign\":false"))

        val importedArn = gateway.importClearKey(
            com.paymentcryptography.shared.ImportClearKeyRequest(
                ClearKeyHex = "00112233445566778899AABBCCDDEEFF",
                KeyAlgorithm = com.paymentcryptography.shared.model.KeyAlgorithm.AES_128,
                KeyUsage = com.paymentcryptography.shared.model.KeyUsage.TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY,
                KeyModesOfUse = com.paymentcryptography.shared.model.KeyModesOfUse(Encrypt = true),
            ),
        )
        assertEquals("arn/imported", importedArn)
        assertEquals("/_emulator/keys/import-clear", importPath)
        gateway.close()
    }

    @Test
    fun `runDataOperation posts to the encoded key path and reads the request id`() = runBlocking {
        var path: String? = null
        val engine = MockEngine { request ->
            path = request.url.encodedPath
            respond(
                """{"KeyArn":"arn/x","CipherText":"DEADBEEF"}""",
                HttpStatusCode.OK,
                headersOf(
                    "X-Hsm-Request-Id" to listOf("req-99"),
                    HttpHeaders.ContentType to listOf("application/json"),
                ),
            )
        }
        val gateway = KtorHsmApiClient("http://localhost:8080", "test-token", HttpClient(engine))
        val result = gateway.runDataOperation(
            DataOperationCall.KeyPath("arn:aws:payment-cryptography:local:0:key/abc", "encrypt"),
            """{"PlainText":"00"}""", "CipherText", "Cipher text",
        )
        assertEquals("req-99", result.requestId)
        assertEquals("DEADBEEF", result.primaryValue)
        assertEquals(200, result.httpStatus)
        assertTrue(path!!.contains("%2F"), "ARN slashes should be URL-encoded: $path")
        gateway.close()
    }

    private companion object {
        const val LIST_KEYS_JSON = """{"Keys":[{"KeyArn":"arn/one","KeyCheckValue":"4F713B","Enabled":true,"Exportable":true,"KeyState":"CREATE_COMPLETE","KeyAttributes":{"KeyAlgorithm":"AES_128","KeyClass":"SYMMETRIC_KEY","KeyUsage":"TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY","KeyModesOfUse":{"Encrypt":true,"Decrypt":true,"Wrap":false}}}]}"""
        const val GET_KEY_JSON = """{"Key":{"KeyArn":"arn/one","KeyCheckValue":"4F713B","Enabled":true,"Exportable":true,"KeyState":"CREATE_COMPLETE","KeyOrigin":"AWS_PAYMENT_CRYPTOGRAPHY","KeyAttributes":{"KeyAlgorithm":"AES_128","KeyClass":"SYMMETRIC_KEY","KeyUsage":"TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY","KeyModesOfUse":{"Encrypt":true,"Decrypt":true}}}}"""
        const val MATERIAL_JSON = """{"keyArn":"arn/one","keyAlgorithm":"AES_128","keyClass":"SYMMETRIC_KEY","keyUsage":"TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY","keyCheckValue":"4F713B","keyCheckValueAlgorithm":"CMAC","exportable":true,"origin":"AWS_PAYMENT_CRYPTOGRAPHY","clearKey":{"label":"Clear key material","rawValue":"00112233445566778899AABBCCDDEEFF","maskedValue":"<masked>","sensitivity":"SECRET_KEY_MATERIAL","byteLength":16,"fingerprint":"ABC","productionExplanation":"x"},"wrappedKey":{"label":"Wrapped at rest","rawValue":"AABB","maskedValue":"<masked>","sensitivity":"SECRET_KEY_MATERIAL","byteLength":2,"fingerprint":"DEF","productionExplanation":"y"},"revealed":true}"""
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
