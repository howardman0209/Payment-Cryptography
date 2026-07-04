package com.paymentcryptographic.shared.controlplane

import com.paymentcryptographic.shared.crypto.Kcv
import com.paymentcryptographic.shared.crypto.asym.RsaKeyExchange
import com.paymentcryptographic.shared.crypto.toHexUpper
import com.paymentcryptographic.shared.dataplane.DataPlaneService
import com.paymentcryptographic.shared.dataplane.PinService
import com.paymentcryptographic.shared.model.KeyAlgorithm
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
import java.util.Base64
import kotlin.io.path.createTempDirectory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/** RSA KeyCryptogram (asymmetric wrap/unwrap) import — the test plays the external KDH. */
class AsymmetricImportApiTest {

    private fun test(block: suspend ApplicationTestBuilder.(HttpClient) -> Unit) =
        testApplication {
            val dir = createTempDirectory("asym-test")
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

    private suspend fun HttpClient.control(operation: String, body: String): HttpResponse =
        post("/") {
            header("X-Amz-Target", "PaymentCryptographyControlPlane.$operation")
            setBody(body)
        }

    private suspend fun getWrappingParameters(client: HttpClient, algorithm: String): Pair<String, String> {
        val response = client.control(
            "GetParametersForImport",
            """{"KeyMaterialType":"KEY_CRYPTOGRAM","WrappingKeyAlgorithm":"$algorithm"}""",
        ).json()
        val token = response.str("ImportToken")
        val certPem = String(Base64.getDecoder().decode(response.str("WrappingKeyCertificate")))
        return token to certPem
    }

    @Test
    fun `RSA-OAEP SHA256 cryptogram import recovers the key`() = test { client ->
        val (token, certPem) = getWrappingParameters(client, "RSA_2048")
        val publicKey = RsaKeyExchange.publicKeyFromCertificatePem(certPem)

        // External KDH side: a known AES-128 key wrapped under the emulator's wrapping cert.
        val keyBytes = ByteArray(16) { (it * 7 + 1).toByte() }
        val expectedKcv = Kcv.compute(KeyAlgorithm.AES_128, keyBytes)
        val cryptogram = RsaKeyExchange.wrap(publicKey, keyBytes, "RSA_OAEP_SHA_256").toHexUpper()

        val imported = client.control(
            "ImportKey",
            """
            {"KeyMaterial":{"KeyCryptogram":{"Exportable":true,"ImportToken":"$token",
              "WrappedKeyCryptogram":"$cryptogram","WrappingSpec":"RSA_OAEP_SHA_256",
              "KeyAttributes":{"KeyAlgorithm":"AES_128","KeyClass":"SYMMETRIC_KEY",
                "KeyUsage":"TR31_K1_KEY_BLOCK_PROTECTION_KEY","KeyModesOfUse":{"Wrap":true,"Unwrap":true}}}}}
            """.trimIndent(),
        ).json().getValue("Key").jsonObject

        assertEquals(expectedKcv, imported.str("KeyCheckValue"))
        assertEquals("EXTERNAL", imported.str("KeyOrigin"))
        assertEquals("AES_128", imported.getValue("KeyAttributes").jsonObject.str("KeyAlgorithm"))
    }

    @Test
    fun `imported KEK can then unwrap a TR-31 key block`() = test { client ->
        val (token, certPem) = getWrappingParameters(client, "RSA_3072")
        val publicKey = RsaKeyExchange.publicKeyFromCertificatePem(certPem)

        // Import an AES-256 KEK via RSA cryptogram.
        val kekBytes = ByteArray(32) { (it + 5).toByte() }
        val cryptogram = RsaKeyExchange.wrap(publicKey, kekBytes, "RSA_OAEP_SHA_256").toHexUpper()
        val kekArn = client.control(
            "ImportKey",
            """
            {"KeyMaterial":{"KeyCryptogram":{"Exportable":true,"ImportToken":"$token",
              "WrappedKeyCryptogram":"$cryptogram","WrappingSpec":"RSA_OAEP_SHA_256",
              "KeyAttributes":{"KeyAlgorithm":"AES_256","KeyClass":"SYMMETRIC_KEY",
                "KeyUsage":"TR31_K1_KEY_BLOCK_PROTECTION_KEY","KeyModesOfUse":{"Wrap":true,"Unwrap":true}}}}}
            """.trimIndent(),
        ).json().getValue("Key").jsonObject.str("KeyArn")

        // Create a working key, export it under the imported KEK, re-import it -> KCV round trips.
        val dek = client.control(
            "CreateKey",
            """{"KeyAttributes":{"KeyAlgorithm":"AES_128","KeyClass":"SYMMETRIC_KEY",
               "KeyUsage":"TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY","KeyModesOfUse":{"Encrypt":true,"Decrypt":true,"Wrap":true,"Unwrap":true}},"Exportable":true}""",
        ).json().getValue("Key").jsonObject
        val block = client.control(
            "ExportKey",
            """{"ExportKeyIdentifier":"${dek.str("KeyArn")}","KeyMaterial":{"Tr31KeyBlock":{"WrappingKeyIdentifier":"$kekArn"}}}""",
        ).json().getValue("WrappedKey").jsonObject.str("KeyMaterial")
        val reimported = client.control(
            "ImportKey",
            """{"KeyMaterial":{"Tr31KeyBlock":{"WrappingKeyIdentifier":"$kekArn","WrappedKeyBlock":"$block"}}}""",
        ).json().getValue("Key").jsonObject
        assertEquals(dek.str("KeyCheckValue"), reimported.str("KeyCheckValue"))
    }

    @Test
    fun `wrong RSA key fails to unwrap`() = test { client ->
        val (token, _) = getWrappingParameters(client, "RSA_2048")
        // Wrap under an unrelated key pair -> service's private key cannot unwrap.
        val strangerKey = RsaKeyExchange.generateKeyPair(2048).public
        val cryptogram = RsaKeyExchange.wrap(strangerKey, ByteArray(16), "RSA_OAEP_SHA_256").toHexUpper()

        val response = client.control(
            "ImportKey",
            """
            {"KeyMaterial":{"KeyCryptogram":{"Exportable":true,"ImportToken":"$token",
              "WrappedKeyCryptogram":"$cryptogram","WrappingSpec":"RSA_OAEP_SHA_256",
              "KeyAttributes":{"KeyAlgorithm":"AES_128","KeyClass":"SYMMETRIC_KEY",
                "KeyUsage":"TR31_K1_KEY_BLOCK_PROTECTION_KEY","KeyModesOfUse":{"Wrap":true,"Unwrap":true}}}}}
            """.trimIndent(),
        )
        assertEquals(HttpStatusCode.BadRequest, response.status)
        assertEquals("ValidationException", response.json().str("__type"))
    }

    @Test
    fun `unknown import token is rejected`() = test { client ->
        val response = client.control(
            "ImportKey",
            """
            {"KeyMaterial":{"KeyCryptogram":{"Exportable":true,"ImportToken":"import-token-doesnotexist000000",
              "WrappedKeyCryptogram":"00112233445566778899AABBCCDDEEFF","WrappingSpec":"RSA_OAEP_SHA_256",
              "KeyAttributes":{"KeyAlgorithm":"AES_128","KeyClass":"SYMMETRIC_KEY",
                "KeyUsage":"TR31_K1_KEY_BLOCK_PROTECTION_KEY","KeyModesOfUse":{"Wrap":true,"Unwrap":true}}}}}
            """.trimIndent(),
        )
        assertEquals(HttpStatusCode.BadRequest, response.status)
        assertEquals("ResourceNotFoundException", response.json().str("__type"))
    }

    @Test
    fun `unsupported key material type is rejected`() = test { client ->
        val response = client.control(
            "GetParametersForImport",
            """{"KeyMaterialType":"ROOT_PUBLIC_KEY_CERTIFICATE","WrappingKeyAlgorithm":"RSA_2048"}""",
        )
        assertEquals(HttpStatusCode.BadRequest, response.status)
        assertEquals("ValidationException", response.json().str("__type"))
    }

    @Test
    fun `parameters response carries a valid certificate chain`() = test { client ->
        val (_, certPem) = getWrappingParameters(client, "RSA_2048")
        assertTrue(certPem.contains("BEGIN CERTIFICATE"), "Certificate should be PEM encoded")
        // The public key must be parseable and RSA.
        val publicKey = RsaKeyExchange.publicKeyFromCertificatePem(certPem)
        assertEquals("RSA", publicKey.algorithm)
    }

    @Test
    fun `import parameters reuse a compatible token only when requested`() = test { client ->
        suspend fun parameters(reuse: Boolean): JsonObject = client.control(
            "GetParametersForImport",
            """{"KeyMaterialType":"KEY_CRYPTOGRAM","WrappingKeyAlgorithm":"RSA_2048","ReuseLastGeneratedToken":$reuse}""",
        ).json()

        val first = parameters(false)
        val reused = parameters(true)
        val fresh = parameters(false)

        assertEquals(first.str("ImportToken"), reused.str("ImportToken"))
        assertEquals(first.str("WrappingKeyCertificate"), reused.str("WrappingKeyCertificate"))
        assertNotEquals(first.str("ImportToken"), fresh.str("ImportToken"))
    }
}
