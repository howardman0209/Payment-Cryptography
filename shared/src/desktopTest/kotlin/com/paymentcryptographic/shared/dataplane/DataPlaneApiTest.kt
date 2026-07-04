package com.paymentcryptographic.shared.dataplane

import com.paymentcryptographic.shared.controlplane.ControlPlaneRouter
import com.paymentcryptographic.shared.controlplane.ControlPlaneService
import com.paymentcryptographic.shared.dataplane.PinService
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

class DataPlaneApiTest {

    private fun dataPlaneTest(block: suspend ApplicationTestBuilder.(HttpClient) -> Unit) =
        testApplication {
            val dir = createTempDirectory("dp-test")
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

    private suspend fun HttpResponse.json(): JsonObject =
        Json.parseToJsonElement(bodyAsText()).jsonObject

    private suspend fun HttpClient.createKey(algorithm: String, usage: String, modes: String): String {
        val body = """
            {
              "KeyAttributes": {
                "KeyAlgorithm": "$algorithm",
                "KeyClass": "SYMMETRIC_KEY",
                "KeyUsage": "$usage",
                "KeyModesOfUse": {$modes}
              },
              "Exportable": true
            }
        """.trimIndent()
        val response = post("/") {
            header("X-Amz-Target", "PaymentCryptographyControlPlane.CreateKey")
            setBody(body)
        }
        return response.json().getValue("Key").jsonObject.getValue("KeyArn").jsonPrimitive.content
    }

    private suspend fun HttpClient.dataCall(path: String, body: String): HttpResponse =
        post(path) {
            header("Content-Type", "application/json")
            setBody(body)
        }

    private fun encryptPath(arn: String, op: String) = "/keys/${arn.encodeURLPathPart()}/$op"

    @Test
    fun `encrypt then decrypt round trip over http`() = dataPlaneTest { client ->
        val arn = client.createKey(
            "AES_256", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
            """"Encrypt": true, "Decrypt": true, "Wrap": true, "Unwrap": true""",
        )
        val plainText = "00112233445566778899AABBCCDDEEFF"
        val iv = "0102030405060708090A0B0C0D0E0F10"

        val encrypted = client.dataCall(
            encryptPath(arn, "encrypt"),
            """{"PlainText":"$plainText","EncryptionAttributes":{"Symmetric":{"Mode":"CBC","InitializationVector":"$iv"}}}""",
        ).json()
        val cipherText = encrypted.getValue("CipherText").jsonPrimitive.content
        assertNotEquals(plainText, cipherText)
        assertEquals(arn, encrypted.getValue("KeyArn").jsonPrimitive.content)

        val decrypted = client.dataCall(
            encryptPath(arn, "decrypt"),
            """{"CipherText":"$cipherText","DecryptionAttributes":{"Symmetric":{"Mode":"CBC","InitializationVector":"$iv"}}}""",
        ).json()
        assertEquals(plainText, decrypted.getValue("PlainText").jsonPrimitive.content)
    }

    @Test
    fun `reencrypt translates between keys`() = dataPlaneTest { client ->
        val modes = """"Encrypt": true, "Decrypt": true, "Wrap": true, "Unwrap": true"""
        val keyA = client.createKey("TDES_2KEY", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", modes)
        val keyB = client.createKey("AES_128", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", modes)
        val plainText = "00112233445566778899AABBCCDDEEFF"

        val underA = client.dataCall(
            encryptPath(keyA, "encrypt"),
            """{"PlainText":"$plainText","EncryptionAttributes":{"Symmetric":{"Mode":"ECB"}}}""",
        ).json().getValue("CipherText").jsonPrimitive.content

        val reencrypted = client.dataCall(
            encryptPath(keyA, "reencrypt"),
            """{"OutgoingKeyIdentifier":"$keyB","CipherText":"$underA",
               "IncomingEncryptionAttributes":{"Symmetric":{"Mode":"ECB"}},
               "OutgoingEncryptionAttributes":{"Symmetric":{"Mode":"CBC"}}}""",
        ).json()
        assertEquals(keyB, reencrypted.getValue("KeyArn").jsonPrimitive.content)

        val decrypted = client.dataCall(
            encryptPath(keyB, "decrypt"),
            """{"CipherText":"${reencrypted.getValue("CipherText").jsonPrimitive.content}",
               "DecryptionAttributes":{"Symmetric":{"Mode":"CBC"}}}""",
        ).json()
        assertEquals(plainText, decrypted.getValue("PlainText").jsonPrimitive.content)
    }

    @Test
    fun `generate and verify mac`() = dataPlaneTest { client ->
        val arn = client.createKey(
            "AES_128", "TR31_M6_ISO_9797_5_CMAC_KEY",
            """"Generate": true, "Verify": true""",
        )
        val message = "AABBCCDD"

        val generated = client.dataCall(
            "/mac/generate",
            """{"KeyIdentifier":"$arn","MessageData":"$message","GenerationAttributes":{"Algorithm":"CMAC"},"MacLength":8}""",
        ).json()
        val mac = generated.getValue("Mac").jsonPrimitive.content
        assertEquals(16, mac.length)

        val verified = client.dataCall(
            "/mac/verify",
            """{"KeyIdentifier":"$arn","MessageData":"$message","Mac":"$mac","VerificationAttributes":{"Algorithm":"CMAC"}}""",
        )
        assertEquals(HttpStatusCode.OK, verified.status)

        val tampered = client.dataCall(
            "/mac/verify",
            """{"KeyIdentifier":"$arn","MessageData":"FFFFFFFF","Mac":"$mac","VerificationAttributes":{"Algorithm":"CMAC"}}""",
        )
        assertEquals(HttpStatusCode.BadRequest, tampered.status)
        assertEquals(
            "VerificationFailedException",
            tampered.json().getValue("__type").jsonPrimitive.content,
        )
    }

    @Test
    fun `missing key returns 404 on data plane`() = dataPlaneTest { client ->
        val response = client.dataCall(
            encryptPath("arn:aws:payment-cryptography:local:000000000000:key/nonexistent00000", "encrypt"),
            """{"PlainText":"00112233445566778899AABBCCDDEEFF","EncryptionAttributes":{"Symmetric":{"Mode":"ECB"}}}""",
        )
        assertEquals(HttpStatusCode.NotFound, response.status)
        assertEquals(
            "ResourceNotFoundException",
            response.json().getValue("__type").jsonPrimitive.content,
        )
    }

    @Test
    fun `key modes of use are enforced`() = dataPlaneTest { client ->
        // Verify-only MAC key must not generate MACs.
        val arn = client.createKey(
            "AES_128", "TR31_M6_ISO_9797_5_CMAC_KEY",
            """"Verify": true""",
        )
        val response = client.dataCall(
            "/mac/generate",
            """{"KeyIdentifier":"$arn","MessageData":"AABBCCDD","GenerationAttributes":{"Algorithm":"CMAC"}}""",
        )
        assertEquals(HttpStatusCode.BadRequest, response.status)
        assertEquals(
            "ValidationException",
            response.json().getValue("__type").jsonPrimitive.content,
        )
    }

    @Test
    fun `dukpt attributes are rejected for now`() = dataPlaneTest { client ->
        val arn = client.createKey(
            "AES_128", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
            """"Encrypt": true, "Decrypt": true""",
        )
        val response = client.dataCall(
            encryptPath(arn, "encrypt"),
            """{"PlainText":"00112233445566778899AABBCCDDEEFF",
               "EncryptionAttributes":{"Dukpt":{"KeySerialNumber":"FFFF9876543210E00001"}}}""",
        )
        assertEquals(HttpStatusCode.BadRequest, response.status)
    }
}
