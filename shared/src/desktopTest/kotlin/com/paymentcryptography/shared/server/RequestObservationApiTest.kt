package com.paymentcryptography.shared.server

import com.paymentcryptography.shared.RequestClientType
import com.paymentcryptography.shared.RequestLogDetail
import com.paymentcryptography.shared.RequestLogList
import com.paymentcryptography.shared.controlplane.AwsJson
import com.paymentcryptography.shared.controlplane.ControlPlaneRouter
import com.paymentcryptography.shared.controlplane.ControlPlaneService
import com.paymentcryptography.shared.dataplane.DataPlaneService
import com.paymentcryptography.shared.dataplane.PinService
import com.paymentcryptography.shared.storage.HsmKeyStore
import com.paymentcryptography.shared.storage.createHsmDatabase
import com.paymentcryptography.shared.vault.Pkcs12KeyVault
import io.ktor.client.request.delete
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.runBlocking
import java.io.File
import kotlin.io.path.createTempDirectory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.test.assertContentEquals

class RequestObservationApiTest {

    @Test
    fun `captures masks reveals and clears AWS requests without recording admin polling`() {
        val dir = createTempDirectory("request-observer")
        val database = createHsmDatabase(dir.resolve("hsm.db").toFile())
        val keyStore = HsmKeyStore(
            database,
            Pkcs12KeyVault(File(dir.toFile(), "kek.p12"), "test-password".toCharArray()),
        )
        val repository = RequestLogRepository(database, keyStore)
        val controlPlane = ControlPlaneRouter(ControlPlaneService(database, keyStore))

        try {
            testApplication {
                application {
                    hsmModule(
                        controlPlane = controlPlane,
                        dataPlane = DataPlaneService(keyStore),
                        pinService = PinService(keyStore),
                        adminToken = ADMIN_TOKEN,
                        requestLogRepository = repository,
                    )
                }

                val success = client.post("/") {
                    header("X-Amz-Target", "PaymentCryptographyControlPlane.ListKeys")
                    header("X-Hsm-Client", "ui")
                    header("Authorization", "Bearer must-not-be-stored")
                    header("X-Test-Secret", "header-secret")
                    contentType(ContentType("application", "x-amz-json-1.0"))
                    setBody("""{"PlainText":"0011223344556677"}""")
                }
                assertEquals(HttpStatusCode.OK, success.status)
                val requestId = assertNotNull(success.headers[REQUEST_ID_HEADER])

                val failure = client.post("/") {
                    contentType(ContentType("application", "x-amz-json-1.0"))
                    setBody("{}")
                }
                assertEquals(HttpStatusCode.BadRequest, failure.status)
                assertNotNull(failure.headers[REQUEST_ID_HEADER])

                val awsCliStyle = client.post("/") {
                    header("X-Amz-Target", "PaymentCryptographyControlPlane.ListKeys")
                    contentType(ContentType("application", "x-amz-json-1.0"))
                    setBody("{}")
                }
                assertEquals(HttpStatusCode.OK, awsCliStyle.status)

                val curlStyleDataPlane = client.post("/mac/generate") {
                    contentType(ContentType.Application.Json)
                    setBody("{}")
                }
                assertEquals(HttpStatusCode.BadRequest, curlStyleDataPlane.status)

                val firstList = client.get("/_emulator/requests") { adminToken() }
                    .bodyAsText().decode<RequestLogList>()
                assertEquals(4, firstList.requests.size)
                assertEquals(RequestClientType.UI, firstList.requests.single { it.requestId == requestId }.clientType)
                assertTrue(firstList.requests.filter { it.statusCode == 400 }.all { it.clientType == RequestClientType.EXTERNAL })
                assertTrue(firstList.requests.any { it.operation == "GenerateMac" && it.plane.name == "DATA" })
                assertTrue(firstList.requests.any {
                    it.operation == "ListKeys" && it.clientType == RequestClientType.EXTERNAL && it.statusCode == 200
                })

                val masked = client.get("/_emulator/requests/$requestId") { adminToken() }
                    .bodyAsText().decode<RequestLogDetail>()
                assertFalse(masked.revealed)
                assertFalse(
                    masked.requestBody.orEmpty().contains("0011223344556677"),
                    "Masked body leaked the raw value: ${masked.requestBody}",
                )
                assertTrue(masked.requestBody.orEmpty().contains("<masked: 16 bytes"))
                assertFalse(masked.requestHeaders.keys.any { it.equals("Authorization", ignoreCase = true) })
                assertFalse(masked.requestHeaders.getValue("X-Test-Secret").contains("header-secret"))

                val revealed = client.get("/_emulator/requests/$requestId?reveal=true") { adminToken() }
                    .bodyAsText().decode<RequestLogDetail>()
                assertTrue(revealed.revealed)
                assertTrue(revealed.requestBody.orEmpty().contains("0011223344556677"))
                assertEquals("header-secret", revealed.requestHeaders["X-Test-Secret"])

                val secondList = client.get("/_emulator/requests") { adminToken() }
                    .bodyAsText().decode<RequestLogList>()
                assertEquals(4, secondList.requests.size)

                assertEquals(HttpStatusCode.OK, client.delete("/_emulator/requests") { adminToken() }.status)
                val empty = client.get("/_emulator/requests") { adminToken() }
                    .bodyAsText().decode<RequestLogList>()
                assertTrue(empty.requests.isEmpty())
            }
        } finally {
            database.close()
        }
    }

    @Test
    fun `encrypted records survive database restart and retention keeps newest 500`() = runBlocking {
        val dir = createTempDirectory("request-persistence")
        val databaseFile = dir.resolve("hsm.db").toFile()
        val vaultFile = dir.resolve("kek.p12").toFile()
        val password = "persistence-password".toCharArray()
        val rawBody = """{"PlainText":"restart-secret"}""".encodeToByteArray()

        val firstDatabase = createHsmDatabase(databaseFile)
        val firstKeyStore = HsmKeyStore(firstDatabase, Pkcs12KeyVault(vaultFile, password))
        val firstRepository = RequestLogRepository(firstDatabase, firstKeyStore)
        firstRepository.record(capturedRequest("persistent", rawBody))

        val stored = assertNotNull(
            assertNotNull(firstDatabase.requestRecordDao().find("persistent")).wrappedRequestBody
        )
        assertFalse(stored.contentEquals(rawBody))
        firstDatabase.close()

        val reopenedDatabase = createHsmDatabase(databaseFile)
        try {
            val reopenedRepository = RequestLogRepository(
                reopenedDatabase,
                HsmKeyStore(reopenedDatabase, Pkcs12KeyVault(vaultFile, password)),
            )
            assertContentEquals(
                rawBody,
                reopenedRepository.detail("persistent", reveal = true)?.requestBody?.encodeToByteArray(),
            )

            repeat(500) { index ->
                reopenedRepository.record(capturedRequest("retained-$index", requestBody = null))
            }
            val retained = reopenedRepository.list()
            assertEquals(500, retained.size)
            assertFalse(retained.any { it.requestId == "persistent" })
            assertTrue(retained.any { it.requestId == "retained-499" })
        } finally {
            reopenedDatabase.close()
        }
    }

    private fun capturedRequest(requestId: String, requestBody: ByteArray?) = CapturedRequest(
        requestId = requestId,
        timestampMillis = System.currentTimeMillis(),
        plane = com.paymentcryptography.shared.RequestPlane.CONTROL,
        operation = "ListKeys",
        method = "POST",
        path = "/",
        amzTarget = "PaymentCryptographyControlPlane.ListKeys",
        statusCode = 200,
        durationMillis = 1,
        errorType = null,
        clientType = RequestClientType.UI,
        keyIdentifiers = emptyList(),
        requestHeaders = emptyMap(),
        requestBody = requestBody,
        responseBody = """{"Keys":[]}""".encodeToByteArray(),
    )

    private fun io.ktor.client.request.HttpRequestBuilder.adminToken() {
        header("X-Hsm-Admin-Token", ADMIN_TOKEN)
    }

    private inline fun <reified T> String.decode(): T = AwsJson.decodeFromString(this)

    private companion object {
        const val ADMIN_TOKEN = "request-test-token"
    }
}
