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

class PinApiTest {

    private fun pinTest(block: suspend ApplicationTestBuilder.(HttpClient) -> Unit) =
        testApplication {
            val dir = createTempDirectory("pin-test")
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

    private suspend fun HttpClient.createKey(algorithm: String, usage: String, modes: String): String {
        val body = """
            {"KeyAttributes":{"KeyAlgorithm":"$algorithm","KeyClass":"SYMMETRIC_KEY","KeyUsage":"$usage",
             "KeyModesOfUse":{$modes}},"Exportable":true}
        """.trimIndent()
        return post("/") {
            header("X-Amz-Target", "PaymentCryptographyControlPlane.CreateKey")
            setBody(body)
        }.json().getValue("Key").jsonObject.str("KeyArn")
    }

    private suspend fun HttpClient.dataCall(path: String, body: String): HttpResponse =
        post(path) { header("Content-Type", "application/json"); setBody(body) }

    private val pan = "43219876543210987"

    @Test
    fun `ibm3624 generate then verify round trip`() = pinTest { client ->
        val pek = client.createKey("TDES_2KEY", "TR31_P0_PIN_ENCRYPTION_KEY",
            """"Encrypt": true, "Decrypt": true, "Wrap": true, "Unwrap": true""")
        val pvk = client.createKey("TDES_2KEY", "TR31_V1_IBM3624_PIN_VERIFICATION_KEY",
            """"Generate": true, "Verify": true""")

        val generated = client.dataCall("/pindata/generate", """
            {"GenerationKeyIdentifier":"$pvk","EncryptionKeyIdentifier":"$pek",
             "PinBlockFormat":"ISO_FORMAT_0","PrimaryAccountNumber":"$pan","PinDataLength":4,
             "GenerationAttributes":{"Ibm3624RandomPin":{"DecimalizationTable":"0123456789012345",
               "PinValidationData":"112233445566","PinValidationDataPadCharacter":"F"}}}
        """.trimIndent()).json()
        val block = generated.str("EncryptedPinBlock")
        val offset = generated.getValue("PinData").jsonObject.str("PinOffset")
        assertEquals(16, block.length)

        val verified = client.dataCall("/pindata/verify", """
            {"VerificationKeyIdentifier":"$pvk","EncryptionKeyIdentifier":"$pek",
             "EncryptedPinBlock":"$block","PinBlockFormat":"ISO_FORMAT_0","PrimaryAccountNumber":"$pan",
             "VerificationAttributes":{"Ibm3624Pin":{"DecimalizationTable":"0123456789012345",
               "PinValidationData":"112233445566","PinValidationDataPadCharacter":"F","PinOffset":"$offset"}}}
        """.trimIndent())
        assertEquals(HttpStatusCode.OK, verified.status)

        val wrongOffset = offset.first().let { if (it == '9') "0" else "9" } + offset.drop(1)
        val rejected = client.dataCall("/pindata/verify", """
            {"VerificationKeyIdentifier":"$pvk","EncryptionKeyIdentifier":"$pek",
             "EncryptedPinBlock":"$block","PinBlockFormat":"ISO_FORMAT_0","PrimaryAccountNumber":"$pan",
             "VerificationAttributes":{"Ibm3624Pin":{"DecimalizationTable":"0123456789012345",
               "PinValidationData":"112233445566","PinValidationDataPadCharacter":"F","PinOffset":"$wrongOffset"}}}
        """.trimIndent())
        assertEquals(HttpStatusCode.BadRequest, rejected.status)
        assertEquals("VerificationFailedException", rejected.json().str("__type"))
    }

    @Test
    fun `visa pvv generate then verify round trip`() = pinTest { client ->
        val pek = client.createKey("TDES_2KEY", "TR31_P0_PIN_ENCRYPTION_KEY",
            """"Encrypt": true, "Decrypt": true, "Wrap": true, "Unwrap": true""")
        val pvk = client.createKey("TDES_2KEY", "TR31_V2_VISA_PIN_VERIFICATION_KEY",
            """"Generate": true, "Verify": true""")

        // Produce an encrypted PIN block for an (unknown) random PIN.
        val block = client.dataCall("/pindata/generate", """
            {"GenerationKeyIdentifier":"$pvk","EncryptionKeyIdentifier":"$pek",
             "PinBlockFormat":"ISO_FORMAT_0","PrimaryAccountNumber":"$pan","PinDataLength":4,
             "GenerationAttributes":{"Ibm3624RandomPin":{"DecimalizationTable":"0123456789012345",
               "PinValidationData":"112233445566","PinValidationDataPadCharacter":"F"}}}
        """.trimIndent()).json().str("EncryptedPinBlock")

        val pvv = client.dataCall("/pindata/generate", """
            {"GenerationKeyIdentifier":"$pvk","EncryptionKeyIdentifier":"$pek",
             "PinBlockFormat":"ISO_FORMAT_0","PrimaryAccountNumber":"$pan",
             "GenerationAttributes":{"VisaPinVerificationValue":{"EncryptedPinBlock":"$block","PinVerificationKeyIndex":1}}}
        """.trimIndent()).json().getValue("PinData").jsonObject.str("VerificationValue")
        assertEquals(4, pvv.length)

        val verified = client.dataCall("/pindata/verify", """
            {"VerificationKeyIdentifier":"$pvk","EncryptionKeyIdentifier":"$pek",
             "EncryptedPinBlock":"$block","PinBlockFormat":"ISO_FORMAT_0","PrimaryAccountNumber":"$pan",
             "VerificationAttributes":{"VisaPin":{"PinVerificationKeyIndex":1,"VerificationValue":"$pvv"}}}
        """.trimIndent())
        assertEquals(HttpStatusCode.OK, verified.status)
    }

    @Test
    fun `translate pin block between keys preserves pin`() = pinTest { client ->
        val pekA = client.createKey("TDES_2KEY", "TR31_P0_PIN_ENCRYPTION_KEY",
            """"Encrypt": true, "Decrypt": true, "Wrap": true, "Unwrap": true""")
        val pekB = client.createKey("TDES_2KEY", "TR31_P0_PIN_ENCRYPTION_KEY",
            """"Encrypt": true, "Decrypt": true, "Wrap": true, "Unwrap": true""")
        val pvk = client.createKey("TDES_2KEY", "TR31_V1_IBM3624_PIN_VERIFICATION_KEY",
            """"Generate": true, "Verify": true""")

        val generated = client.dataCall("/pindata/generate", """
            {"GenerationKeyIdentifier":"$pvk","EncryptionKeyIdentifier":"$pekA",
             "PinBlockFormat":"ISO_FORMAT_0","PrimaryAccountNumber":"$pan","PinDataLength":4,
             "GenerationAttributes":{"Ibm3624RandomPin":{"DecimalizationTable":"0123456789012345",
               "PinValidationData":"112233445566","PinValidationDataPadCharacter":"F"}}}
        """.trimIndent()).json()
        val blockA = generated.str("EncryptedPinBlock")
        val offset = generated.getValue("PinData").jsonObject.str("PinOffset")

        // Translate ISO-0 under PEK-A to ISO-3 under PEK-B.
        val translated = client.dataCall("/pindata/translate", """
            {"IncomingKeyIdentifier":"$pekA","OutgoingKeyIdentifier":"$pekB",
             "EncryptedPinBlock":"$blockA",
             "IncomingTranslationAttributes":{"IsoFormat0":{"PrimaryAccountNumber":"$pan"}},
             "OutgoingTranslationAttributes":{"IsoFormat3":{"PrimaryAccountNumber":"$pan"}}}
        """.trimIndent()).json()
        val blockB = translated.str("PinBlock")
        assertTrue(blockB != blockA)

        // The translated block must still verify against the same PIN offset.
        val verified = client.dataCall("/pindata/verify", """
            {"VerificationKeyIdentifier":"$pvk","EncryptionKeyIdentifier":"$pekB",
             "EncryptedPinBlock":"$blockB","PinBlockFormat":"ISO_FORMAT_3","PrimaryAccountNumber":"$pan",
             "VerificationAttributes":{"Ibm3624Pin":{"DecimalizationTable":"0123456789012345",
               "PinValidationData":"112233445566","PinValidationDataPadCharacter":"F","PinOffset":"$offset"}}}
        """.trimIndent())
        assertEquals(HttpStatusCode.OK, verified.status)
    }

    @Test
    fun `iso format 4 generate and verify with aes pek`() = pinTest { client ->
        val pek = client.createKey("AES_128", "TR31_P0_PIN_ENCRYPTION_KEY",
            """"Encrypt": true, "Decrypt": true, "Wrap": true, "Unwrap": true""")
        val pvk = client.createKey("TDES_2KEY", "TR31_V1_IBM3624_PIN_VERIFICATION_KEY",
            """"Generate": true, "Verify": true""")

        val generated = client.dataCall("/pindata/generate", """
            {"GenerationKeyIdentifier":"$pvk","EncryptionKeyIdentifier":"$pek",
             "PinBlockFormat":"ISO_FORMAT_4","PrimaryAccountNumber":"$pan","PinDataLength":4,
             "GenerationAttributes":{"Ibm3624RandomPin":{"DecimalizationTable":"0123456789012345",
               "PinValidationData":"112233445566","PinValidationDataPadCharacter":"F"}}}
        """.trimIndent()).json()
        val block = generated.str("EncryptedPinBlock")
        val offset = generated.getValue("PinData").jsonObject.str("PinOffset")
        assertEquals(32, block.length)

        val verified = client.dataCall("/pindata/verify", """
            {"VerificationKeyIdentifier":"$pvk","EncryptionKeyIdentifier":"$pek",
             "EncryptedPinBlock":"$block","PinBlockFormat":"ISO_FORMAT_4","PrimaryAccountNumber":"$pan",
             "VerificationAttributes":{"Ibm3624Pin":{"DecimalizationTable":"0123456789012345",
               "PinValidationData":"112233445566","PinValidationDataPadCharacter":"F","PinOffset":"$offset"}}}
        """.trimIndent())
        assertEquals(HttpStatusCode.OK, verified.status)
    }

    @Test
    fun `dukpt pin verification is rejected`() = pinTest { client ->
        val pek = client.createKey("TDES_2KEY", "TR31_P0_PIN_ENCRYPTION_KEY",
            """"Encrypt": true, "Decrypt": true""")
        val pvk = client.createKey("TDES_2KEY", "TR31_V1_IBM3624_PIN_VERIFICATION_KEY",
            """"Generate": true, "Verify": true""")
        val response = client.dataCall("/pindata/verify", """
            {"VerificationKeyIdentifier":"$pvk","EncryptionKeyIdentifier":"$pek",
             "EncryptedPinBlock":"0011223344556677","PinBlockFormat":"ISO_FORMAT_0","PrimaryAccountNumber":"$pan",
             "DukptAttributes":{"DukptDerivationType":"TDES_2KEY","KeySerialNumber":"FFFF9876543210E00001"},
             "VerificationAttributes":{"VisaPin":{"PinVerificationKeyIndex":1,"VerificationValue":"1234"}}}
        """.trimIndent())
        assertEquals(HttpStatusCode.BadRequest, response.status)
        assertEquals("ValidationException", response.json().str("__type"))
    }
}
