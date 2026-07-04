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
import io.ktor.http.encodeURLPathPart
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.io.path.createTempDirectory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals

/** DUKPT integration: the BDK is stored; per-transaction keys are derived from the KSN. */
class DukptApiTest {

    private fun dukptTest(block: suspend ApplicationTestBuilder.(HttpClient) -> Unit) =
        testApplication {
            val dir = createTempDirectory("dukpt-test")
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

    private suspend fun HttpClient.createBdk(): String {
        val body = """
            {"KeyAttributes":{"KeyAlgorithm":"TDES_2KEY","KeyClass":"SYMMETRIC_KEY",
             "KeyUsage":"TR31_B0_BASE_DERIVATION_KEY","KeyModesOfUse":{"DeriveKey":true}},"Exportable":true}
        """.trimIndent()
        return post("/") {
            header("X-Amz-Target", "PaymentCryptographyControlPlane.CreateKey")
            setBody(body)
        }.json().getValue("Key").jsonObject.str("KeyArn")
    }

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

    private suspend fun HttpClient.createPvk(): String =
        createKey("TDES_2KEY", "TR31_V1_IBM3624_PIN_VERIFICATION_KEY", """"Generate":true,"Verify":true""")

    private suspend fun HttpClient.createPek(): String =
        createKey("TDES_2KEY", "TR31_P0_PIN_ENCRYPTION_KEY", """"Encrypt":true,"Decrypt":true,"Wrap":true,"Unwrap":true""")

    private suspend fun HttpClient.dataCall(path: String, body: String): HttpResponse =
        post(path) { header("Content-Type", "application/json"); setBody(body) }

    private fun keyPath(arn: String, op: String) = "/keys/${arn.encodeURLPathPart()}/$op"

    private val ksn = "FFFF9876543210E00001"

    @Test
    fun `dukpt encrypt then decrypt round trip`() = dukptTest { client ->
        val bdk = client.createBdk()
        val plainText = "0011223344556677"

        val encrypted = client.dataCall(keyPath(bdk, "encrypt"), """
            {"PlainText":"$plainText",
             "EncryptionAttributes":{"Dukpt":{"KeySerialNumber":"$ksn","Mode":"CBC"}}}
        """.trimIndent()).json()
        val cipherText = encrypted.str("CipherText")
        assertNotEquals(plainText, cipherText)

        val decrypted = client.dataCall(keyPath(bdk, "decrypt"), """
            {"CipherText":"$cipherText",
             "DecryptionAttributes":{"Dukpt":{"KeySerialNumber":"$ksn","Mode":"CBC"}}}
        """.trimIndent()).json()
        assertEquals(plainText, decrypted.str("PlainText"))
    }

    @Test
    fun `different ksn counters produce different ciphertext`() = dukptTest { client ->
        val bdk = client.createBdk()
        fun body(ksn: String) = """
            {"PlainText":"0011223344556677","EncryptionAttributes":{"Dukpt":{"KeySerialNumber":"$ksn","Mode":"ECB"}}}
        """.trimIndent()
        val c1 = client.dataCall(keyPath(bdk, "encrypt"), body("FFFF9876543210E00001")).json().str("CipherText")
        val c2 = client.dataCall(keyPath(bdk, "encrypt"), body("FFFF9876543210E00002")).json().str("CipherText")
        assertNotEquals(c1, c2)
    }

    @Test
    fun `dukpt mac generate and verify`() = dukptTest { client ->
        val bdk = client.createBdk()
        val message = "AABBCCDDEEFF0011"

        val mac = client.dataCall("/mac/generate", """
            {"KeyIdentifier":"$bdk","MessageData":"$message",
             "GenerationAttributes":{"DukptCmac":{"KeySerialNumber":"$ksn","DukptKeyVariant":"BIDIRECTIONAL"}}}
        """.trimIndent()).json().str("Mac")

        val verified = client.dataCall("/mac/verify", """
            {"KeyIdentifier":"$bdk","MessageData":"$message","Mac":"$mac",
             "VerificationAttributes":{"DukptCmac":{"KeySerialNumber":"$ksn","DukptKeyVariant":"BIDIRECTIONAL"}}}
        """.trimIndent())
        assertEquals(HttpStatusCode.OK, verified.status)
    }

    @Test
    fun `dukpt translate then verify with ibm3624`() = dukptTest { client ->
        val bdk = client.createBdk()
        val pek = client.createPek()
        val pvk = client.createPvk()
        val pan = "43219876543210987"

        val generated = client.dataCall("/pindata/generate", """
            {"GenerationKeyIdentifier":"$pvk","EncryptionKeyIdentifier":"$pek",
             "PinBlockFormat":"ISO_FORMAT_0","PrimaryAccountNumber":"$pan","PinDataLength":4,
             "GenerationAttributes":{"Ibm3624RandomPin":{"DecimalizationTable":"0123456789012345",
               "PinValidationData":"112233445566","PinValidationDataPadCharacter":"F"}}}
        """.trimIndent()).json()
        val pekBlock = generated.str("EncryptedPinBlock")
        val offset = generated.getValue("PinData").jsonObject.str("PinOffset")

        // Translate PEK -> DUKPT (outgoing derived from BDK+KSN).
        val dukptBlock = client.dataCall("/pindata/translate", """
            {"IncomingKeyIdentifier":"$pek","OutgoingKeyIdentifier":"$bdk",
             "EncryptedPinBlock":"$pekBlock",
             "IncomingTranslationAttributes":{"IsoFormat0":{"PrimaryAccountNumber":"$pan"}},
             "OutgoingTranslationAttributes":{"IsoFormat0":{"PrimaryAccountNumber":"$pan"}},
             "OutgoingDukptAttributes":{"KeySerialNumber":"$ksn"}}
        """.trimIndent()).json().str("PinBlock")

        // Verify the DUKPT-encrypted block using the same KSN.
        val verified = client.dataCall("/pindata/verify", """
            {"VerificationKeyIdentifier":"$pvk","EncryptionKeyIdentifier":"$bdk",
             "EncryptedPinBlock":"$dukptBlock","PinBlockFormat":"ISO_FORMAT_0","PrimaryAccountNumber":"$pan",
             "DukptAttributes":{"KeySerialNumber":"$ksn","DukptDerivationType":"TDES_2KEY"},
             "VerificationAttributes":{"Ibm3624Pin":{"DecimalizationTable":"0123456789012345",
               "PinValidationData":"112233445566","PinValidationDataPadCharacter":"F","PinOffset":"$offset"}}}
        """.trimIndent())
        assertEquals(HttpStatusCode.OK, verified.status)
    }

    @Test
    fun `aes dukpt encrypt then decrypt round trip`() = dukptTest { client ->
        // AES-128 BDK -> X9.24-3 AES DUKPT with a 12-byte (24-hex) KSN.
        val bdk = client.createKey(
            "AES_128", "TR31_B0_BASE_DERIVATION_KEY", """"DeriveKey":true""",
        )
        val aesKsn = "123456789012345600000001"
        val plainText = "00112233445566778899AABBCCDDEEFF" // 16 bytes for AES

        val encrypted = client.dataCall(keyPath(bdk, "encrypt"), """
            {"PlainText":"$plainText",
             "EncryptionAttributes":{"Dukpt":{"KeySerialNumber":"$aesKsn","Mode":"CBC"}}}
        """.trimIndent()).json()
        val cipherText = encrypted.str("CipherText")
        assertNotEquals(plainText, cipherText)

        val decrypted = client.dataCall(keyPath(bdk, "decrypt"), """
            {"CipherText":"$cipherText",
             "DecryptionAttributes":{"Dukpt":{"KeySerialNumber":"$aesKsn","Mode":"CBC"}}}
        """.trimIndent()).json()
        assertEquals(plainText, decrypted.str("PlainText"))
    }

    @Test
    fun `wrong length ksn is rejected`() = dukptTest { client ->
        val bdk = client.createBdk() // TDES BDK expects a 10-byte KSN
        val response = client.dataCall(keyPath(bdk, "encrypt"), """
            {"PlainText":"0011223344556677",
             "EncryptionAttributes":{"Dukpt":{"KeySerialNumber":"1234567890123456"}}}
        """.trimIndent())
        assertEquals(HttpStatusCode.BadRequest, response.status)
        assertEquals("ValidationException", response.json().str("__type"))
    }
}
