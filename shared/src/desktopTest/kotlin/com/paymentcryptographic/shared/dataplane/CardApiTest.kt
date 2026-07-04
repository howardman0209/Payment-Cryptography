package com.paymentcryptographic.shared.dataplane

import com.paymentcryptographic.shared.controlplane.ControlPlaneRouter
import com.paymentcryptographic.shared.controlplane.ControlPlaneService
import com.paymentcryptographic.shared.server.hsmModule
import com.paymentcryptographic.shared.storage.HsmKeyStore
import com.paymentcryptographic.shared.storage.createHsmDatabase
import com.paymentcryptographic.shared.vault.Pkcs12KeyVault
import io.ktor.client.HttpClient
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.io.path.createTempDirectory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class CardApiTest {

    private fun cardTest(block: suspend ApplicationTestBuilder.(HttpClient) -> Unit) =
        testApplication {
            val dir = createTempDirectory("card-test")
            val database = createHsmDatabase(dir.resolve("hsm.db").toFile())
            val keyStore = HsmKeyStore(database, Pkcs12KeyVault(dir.resolve("kek.p12").toFile(), "test".toCharArray()))
            application {
                hsmModule(
                    ControlPlaneRouter(ControlPlaneService(database, keyStore)),
                    DataPlaneService(keyStore),
                    PinService(keyStore),
                )
            }
            block(client)
        }

    private suspend fun HttpResponse.json(): JsonObject = Json.parseToJsonElement(bodyAsText()).jsonObject
    private fun JsonObject.str(key: String) = getValue(key).jsonPrimitive.content

    private suspend fun HttpClient.createCvk(): String {
        val body = """
            {"KeyAttributes":{"KeyAlgorithm":"TDES_2KEY","KeyClass":"SYMMETRIC_KEY",
             "KeyUsage":"TR31_C0_CARD_VERIFICATION_KEY",
             "KeyModesOfUse":{"Generate":true,"Verify":true}},"Exportable":true}
        """.trimIndent()
        return post("/") {
            header("X-Amz-Target", "PaymentCryptographyControlPlane.CreateKey")
            setBody(body)
        }.json().getValue("Key").jsonObject.str("KeyArn")
    }

    private suspend fun HttpClient.dataCall(path: String, body: String): HttpResponse =
        post(path) { header("Content-Type", "application/json"); setBody(body) }

    private val pan = "4012345678909"

    @Test
    fun `cvv2 generate then verify round trip`() = cardTest { client ->
        val cvk = client.createCvk()
        val generated = client.dataCall("/cardvalidationdata/generate", """
            {"KeyIdentifier":"$cvk","PrimaryAccountNumber":"$pan",
             "GenerationAttributes":{"CardVerificationValue2":{"CardExpiryDate":"2412"}}}
        """.trimIndent()).json()
        val cvv = generated.str("ValidationData")
        assertEquals(3, cvv.length)
        assertEquals(cvk, generated.str("KeyArn"))

        val verified = client.dataCall("/cardvalidationdata/verify", """
            {"KeyIdentifier":"$cvk","PrimaryAccountNumber":"$pan","ValidationData":"$cvv",
             "VerificationAttributes":{"CardVerificationValue2":{"CardExpiryDate":"2412"}}}
        """.trimIndent())
        assertEquals(HttpStatusCode.OK, verified.status)

        val wrong = if (cvv == "999") "000" else "999"
        val rejected = client.dataCall("/cardvalidationdata/verify", """
            {"KeyIdentifier":"$cvk","PrimaryAccountNumber":"$pan","ValidationData":"$wrong",
             "VerificationAttributes":{"CardVerificationValue2":{"CardExpiryDate":"2412"}}}
        """.trimIndent())
        assertEquals(HttpStatusCode.BadRequest, rejected.status)
        assertEquals("VerificationFailedException", rejected.json().str("__type"))
    }

    @Test
    fun `cvv1 uses service code and supports length 5`() = cardTest { client ->
        val cvk = client.createCvk()
        val generated = client.dataCall("/cardvalidationdata/generate", """
            {"KeyIdentifier":"$cvk","PrimaryAccountNumber":"$pan","ValidationDataLength":5,
             "GenerationAttributes":{"CardVerificationValue1":{"CardExpiryDate":"2412","ServiceCode":"201"}}}
        """.trimIndent()).json()
        val cvv = generated.str("ValidationData")
        assertEquals(5, cvv.length)

        val verified = client.dataCall("/cardvalidationdata/verify", """
            {"KeyIdentifier":"$cvk","PrimaryAccountNumber":"$pan","ValidationData":"$cvv",
             "VerificationAttributes":{"CardVerificationValue1":{"CardExpiryDate":"2412","ServiceCode":"201"}}}
        """.trimIndent())
        assertEquals(HttpStatusCode.OK, verified.status)
    }

    @Test
    fun `wrong service code fails verification`() = cardTest { client ->
        val cvk = client.createCvk()
        val cvv = client.dataCall("/cardvalidationdata/generate", """
            {"KeyIdentifier":"$cvk","PrimaryAccountNumber":"$pan",
             "GenerationAttributes":{"CardVerificationValue1":{"CardExpiryDate":"2412","ServiceCode":"101"}}}
        """.trimIndent()).json().str("ValidationData")

        val rejected = client.dataCall("/cardvalidationdata/verify", """
            {"KeyIdentifier":"$cvk","PrimaryAccountNumber":"$pan","ValidationData":"$cvv",
             "VerificationAttributes":{"CardVerificationValue1":{"CardExpiryDate":"2412","ServiceCode":"999"}}}
        """.trimIndent())
        assertEquals(HttpStatusCode.BadRequest, rejected.status)
        assertEquals("VerificationFailedException", rejected.json().str("__type"))
    }

    @Test
    fun `unsupported dynamic cvv is rejected`() = cardTest { client ->
        val cvk = client.createCvk()
        val response = client.dataCall("/cardvalidationdata/generate", """
            {"KeyIdentifier":"$cvk","PrimaryAccountNumber":"$pan",
             "GenerationAttributes":{"DynamicCardVerificationValue":{"ApplicationTransactionCounter":"1234",
               "PanSequenceNumber":"01","ServiceCode":"101","CardExpiryDate":"2412"}}}
        """.trimIndent())
        assertEquals(HttpStatusCode.BadRequest, response.status)
        assertEquals("ValidationException", response.json().str("__type"))
    }
}
