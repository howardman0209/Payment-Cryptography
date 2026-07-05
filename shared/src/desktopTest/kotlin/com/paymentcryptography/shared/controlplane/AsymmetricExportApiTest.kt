package com.paymentcryptography.shared.controlplane

import com.paymentcryptography.shared.crypto.Kcv
import com.paymentcryptography.shared.crypto.asym.EccKeyExchange
import com.paymentcryptography.shared.crypto.asym.RsaKeyExchange
import com.paymentcryptography.shared.crypto.asym.Tr34KeyToken
import com.paymentcryptography.shared.crypto.hexToBytes
import com.paymentcryptography.shared.crypto.toHexUpper
import com.paymentcryptography.shared.crypto.keyblock.KeyBlockHeader
import com.paymentcryptography.shared.dataplane.DataPlaneService
import com.paymentcryptography.shared.dataplane.PinService
import com.paymentcryptography.shared.model.KeyAlgorithm
import com.paymentcryptography.shared.server.hsmModule
import com.paymentcryptography.shared.storage.HsmKeyStore
import com.paymentcryptography.shared.storage.createHsmDatabase
import com.paymentcryptography.shared.vault.Pkcs12KeyVault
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

class AsymmetricExportApiTest {

    private fun test(block: suspend ApplicationTestBuilder.(HttpClient) -> Unit) =
        testApplication {
            val dir = createTempDirectory("asym-export-test")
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

    private suspend fun HttpClient.createExportableKey(algorithm: String = "AES_128"): JsonObject =
        control(
            "CreateKey",
            """
            {"KeyAttributes":{"KeyAlgorithm":"$algorithm","KeyClass":"SYMMETRIC_KEY",
              "KeyUsage":"TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
              "KeyModesOfUse":{"Encrypt":true,"Decrypt":true}},"Exportable":true}
            """.trimIndent(),
        ).json().getValue("Key").jsonObject

    @Test
    fun `RSA KeyCryptogram export wraps a key under the supplied certificate`() = test { client ->
        val recipient = RsaKeyExchange.generateKeyPair(2048)
        val certificate = RsaKeyExchange.selfSignedCertificate(recipient, "External KRD")
        val certificateBase64 = Base64.getEncoder().encodeToString(
            RsaKeyExchange.toPem(certificate).encodeToByteArray()
        )

        listOf(KeyAlgorithm.AES_128, KeyAlgorithm.TDES_2KEY).forEach { algorithm ->
            val key = client.createExportableKey(algorithm.name)
            listOf("RSA_OAEP_SHA_256", "RSA_OAEP_SHA_512").forEach { wrappingSpec ->
                val wrapped = client.control(
                    "ExportKey",
                    """
                    {"ExportKeyIdentifier":"${key.str("KeyArn")}","KeyMaterial":{"KeyCryptogram":{
                      "CertificateAuthorityPublicKeyIdentifier":"arn:aws:payment-cryptography:local:000000000000:key/externalca00000000",
                      "WrappingKeyCertificate":"$certificateBase64","WrappingSpec":"$wrappingSpec"}}}
                    """.trimIndent(),
                ).json().getValue("WrappedKey").jsonObject

                assertEquals("KEY_CRYPTOGRAM", wrapped.str("WrappedKeyMaterialFormat"))
                val clearKey = RsaKeyExchange.unwrap(
                    recipient.private,
                    wrapped.str("KeyMaterial").hexToBytes(),
                    wrappingSpec,
                )
                assertEquals(key.str("KeyCheckValue"), Kcv.compute(algorithm, clearKey))
                clearKey.fill(0)
            }
        }
    }

    @Test
    fun `RSA KeyCryptogram export rejects unsupported keys and certificates`() = test { client ->
        val rsa = RsaKeyExchange.generateKeyPair(2048)
        val rsaCertificateBase64 = Base64.getEncoder().encodeToString(
            RsaKeyExchange.toPem(RsaKeyExchange.selfSignedCertificate(rsa, "External KRD")).encodeToByteArray()
        )
        val aes256 = client.createExportableKey("AES_256")
        val unsupportedKey = client.control(
            "ExportKey",
            """
            {"ExportKeyIdentifier":"${aes256.str("KeyArn")}","KeyMaterial":{"KeyCryptogram":{
              "CertificateAuthorityPublicKeyIdentifier":"alias/external-ca",
              "WrappingKeyCertificate":"$rsaCertificateBase64"}}}
            """.trimIndent(),
        )
        assertEquals(HttpStatusCode.BadRequest, unsupportedKey.status)
        assertEquals("ValidationException", unsupportedKey.json().str("__type"))

        val aes128 = client.createExportableKey()
        val ecc = EccKeyExchange.generateKeyPair(KeyAlgorithm.ECC_NIST_P256)
        val eccCertificateBase64 = Base64.getEncoder().encodeToString(
            RsaKeyExchange.toPem(EccKeyExchange.selfSignedCertificate(ecc, "External ECC KRD")).encodeToByteArray()
        )
        val nonRsaCertificate = client.control(
            "ExportKey",
            """
            {"ExportKeyIdentifier":"${aes128.str("KeyArn")}","KeyMaterial":{"KeyCryptogram":{
              "CertificateAuthorityPublicKeyIdentifier":"alias/external-ca",
              "WrappingKeyCertificate":"$eccCertificateBase64"}}}
            """.trimIndent(),
        )
        assertEquals(HttpStatusCode.BadRequest, nonRsaCertificate.status)
        assertEquals("ValidationException", nonRsaCertificate.json().str("__type"))

        val weakRsa = RsaKeyExchange.generateKeyPair(1024)
        val weakCertificateBase64 = Base64.getEncoder().encodeToString(
            RsaKeyExchange.toPem(RsaKeyExchange.selfSignedCertificate(weakRsa, "Weak KRD")).encodeToByteArray()
        )
        val weakCertificate = client.control(
            "ExportKey",
            """
            {"ExportKeyIdentifier":"${aes128.str("KeyArn")}","KeyMaterial":{"KeyCryptogram":{
              "CertificateAuthorityPublicKeyIdentifier":"alias/external-ca",
              "WrappingKeyCertificate":"$weakCertificateBase64"}}}
            """.trimIndent(),
        )
        assertEquals(HttpStatusCode.BadRequest, weakCertificate.status)
        assertEquals("ValidationException", weakCertificate.json().str("__type"))
    }

    @Test
    fun `export parameters support explicit token reuse`() = test { client ->
        suspend fun parameters(reuse: Boolean): JsonObject = client.control(
            "GetParametersForExport",
            """{"KeyMaterialType":"TR34_KEY_BLOCK","SigningKeyAlgorithm":"RSA_2048","ReuseLastGeneratedToken":$reuse}""",
        ).json()

        val first = parameters(false)
        val reused = parameters(true)
        val fresh = parameters(false)

        assertEquals(first.str("ExportToken"), reused.str("ExportToken"))
        assertEquals(first.str("SigningKeyCertificate"), reused.str("SigningKeyCertificate"))
        assertNotEquals(first.str("ExportToken"), fresh.str("ExportToken"))
        val certificatePem = String(Base64.getDecoder().decode(first.str("SigningKeyCertificate")))
        assertEquals("RSA", RsaKeyExchange.publicKeyFromCertificatePem(certificatePem).algorithm)
    }

    @Test
    fun `TR-34 export token signs a key block for the external KRD`() = test { client ->
        val parameters = client.control(
            "GetParametersForExport",
            """{"KeyMaterialType":"TR34_KEY_BLOCK","SigningKeyAlgorithm":"RSA_2048"}""",
        ).json()
        val recipient = RsaKeyExchange.generateKeyPair(2048)
        val recipientCertificate = RsaKeyExchange.selfSignedCertificate(recipient, "External KRD")
        val recipientCertificateBase64 = Base64.getEncoder().encodeToString(
            RsaKeyExchange.toPem(recipientCertificate).encodeToByteArray()
        )
        val nonce = "167EB0E72781E4940112233445566778".hexToBytes()
        val key = client.createExportableKey()

        val wrapped = client.control(
            "ExportKey",
            """
            {"ExportKeyIdentifier":"${key.str("KeyArn")}","KeyMaterial":{"Tr34KeyBlock":{
              "CertificateAuthorityPublicKeyIdentifier":"arn:aws:payment-cryptography:local:000000000000:key/externalca00000000",
              "KeyBlockFormat":"X9_TR34_2012","WrappingKeyCertificate":"$recipientCertificateBase64",
              "ExportToken":"${parameters.str("ExportToken")}","RandomNonce":"${nonce.toHexUpper()}",
              "KeyBlockHeaders":{"KeyExportability":"NON_EXPORTABLE","KeyVersion":"B2"}}}}
            """.trimIndent(),
        ).json().getValue("WrappedKey").jsonObject

        assertEquals("TR34_KEY_BLOCK", wrapped.str("WrappedKeyMaterialFormat"))
        val signingCertificatePem = String(Base64.getDecoder().decode(parameters.str("SigningKeyCertificate")))
        val imported = Tr34KeyToken.unwrap(
            wrapped.str("KeyMaterial").hexToBytes(),
            recipient.private,
            RsaKeyExchange.certificateFromPem(signingCertificatePem),
            nonce,
        )
        assertEquals(key.str("KeyCheckValue"), Kcv.compute(KeyAlgorithm.AES_128, imported.key))
        val header = KeyBlockHeader.parse(imported.keyBlockHeader)
        assertEquals("B2", header.keyVersionNumber)
        assertEquals('N', header.exportability)
        imported.key.fill(0)
    }

    @Test
    fun `DUKPT initial key exports as a transient B1 TR-34 block`() = test { client ->
        val parameters = client.control(
            "GetParametersForExport",
            """{"KeyMaterialType":"TR34_KEY_BLOCK","SigningKeyAlgorithm":"RSA_2048"}""",
        ).json()
        val recipient = RsaKeyExchange.generateKeyPair(2048)
        val recipientCertificate = RsaKeyExchange.selfSignedCertificate(recipient, "External KRD")
        val recipientCertificateBase64 = Base64.getEncoder().encodeToString(
            RsaKeyExchange.toPem(recipientCertificate).encodeToByteArray()
        )
        val nonce = "00112233445566778899AABBCCDDEEFF".hexToBytes()
        val bdk = client.control(
            "CreateKey",
            """{"KeyAttributes":{"KeyAlgorithm":"AES_128","KeyClass":"SYMMETRIC_KEY",
               "KeyUsage":"TR31_B0_BASE_DERIVATION_KEY","KeyModesOfUse":{"DeriveKey":true}},"Exportable":true}""",
        ).json().getValue("Key").jsonObject

        val wrapped = client.control(
            "ExportKey",
            """
            {"ExportKeyIdentifier":"${bdk.str("KeyArn")}",
             "ExportAttributes":{"ExportDukptInitialKey":{"KeySerialNumber":"123456789012345600000000"}},
             "KeyMaterial":{"Tr34KeyBlock":{
               "CertificateAuthorityPublicKeyIdentifier":"arn:aws:payment-cryptography:local:000000000000:key/externalca00000000",
               "KeyBlockFormat":"X9_TR34_2012","WrappingKeyCertificate":"$recipientCertificateBase64",
               "ExportToken":"${parameters.str("ExportToken")}","RandomNonce":"${nonce.toHexUpper()}"}}}
            """.trimIndent(),
        ).json().getValue("WrappedKey").jsonObject

        val signingCertificatePem = String(Base64.getDecoder().decode(parameters.str("SigningKeyCertificate")))
        val imported = Tr34KeyToken.unwrap(
            wrapped.str("KeyMaterial").hexToBytes(),
            recipient.private,
            RsaKeyExchange.certificateFromPem(signingCertificatePem),
            nonce,
        )
        val header = KeyBlockHeader.parse(imported.keyBlockHeader)
        assertEquals("B1", header.keyUsage)
        assertEquals('A', header.algorithm)
        assertEquals('X', header.modeOfUse)
        assertEquals('S', header.exportability)
        assertEquals("CMAC", wrapped.str("KeyCheckValueAlgorithm"))
        assertEquals(wrapped.str("KeyCheckValue"), Kcv.compute(KeyAlgorithm.AES_128, imported.key))
        imported.key.fill(0)
    }

    @Test
    fun `invalid asymmetric export parameters return AWS validation errors`() = test { client ->
        val invalidAlgorithm = client.control(
            "GetParametersForExport",
            """{"KeyMaterialType":"TR34_KEY_BLOCK","SigningKeyAlgorithm":"RSA_3072"}""",
        )
        assertEquals(HttpStatusCode.BadRequest, invalidAlgorithm.status)
        assertEquals("ValidationException", invalidAlgorithm.json().str("__type"))

        val key = client.createExportableKey()
        val invalidCertificate = client.control(
            "ExportKey",
            """
            {"ExportKeyIdentifier":"${key.str("KeyArn")}","KeyMaterial":{"KeyCryptogram":{
              "CertificateAuthorityPublicKeyIdentifier":"alias/external-ca",
              "WrappingKeyCertificate":"not-a-certificate","WrappingSpec":"RSA_OAEP_SHA_256"}}}
            """.trimIndent(),
        )
        assertEquals(HttpStatusCode.BadRequest, invalidCertificate.status)
        assertEquals("ValidationException", invalidCertificate.json().str("__type"))

        val recipient = RsaKeyExchange.generateKeyPair(2048)
        val recipientCertificate = RsaKeyExchange.selfSignedCertificate(recipient, "External KRD")
        val recipientCertificateBase64 = Base64.getEncoder().encodeToString(
            RsaKeyExchange.toPem(recipientCertificate).encodeToByteArray()
        )
        val unknownToken = client.control(
            "ExportKey",
            """
            {"ExportKeyIdentifier":"${key.str("KeyArn")}","KeyMaterial":{"Tr34KeyBlock":{
              "CertificateAuthorityPublicKeyIdentifier":"alias/external-ca","KeyBlockFormat":"X9_TR34_2012",
              "WrappingKeyCertificate":"$recipientCertificateBase64",
              "ExportToken":"export-token-doesnotexist000000","RandomNonce":"0011223344556677"}}}
            """.trimIndent(),
        )
        assertEquals(HttpStatusCode.BadRequest, unknownToken.status)
        assertEquals("ResourceNotFoundException", unknownToken.json().str("__type"))
    }
}
