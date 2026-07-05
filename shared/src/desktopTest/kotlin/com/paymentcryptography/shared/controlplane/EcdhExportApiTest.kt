package com.paymentcryptography.shared.controlplane

import com.paymentcryptography.shared.crypto.Kcv
import com.paymentcryptography.shared.crypto.asym.EccKeyExchange
import com.paymentcryptography.shared.crypto.asym.RsaKeyExchange
import com.paymentcryptography.shared.crypto.hexToBytes
import com.paymentcryptography.shared.crypto.keyblock.AesKeyBlock
import com.paymentcryptography.shared.crypto.keyblock.KeyBlockHeader
import com.paymentcryptography.shared.crypto.keyblock.TdesKeyBlock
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

/** ECDH export — the test plays the receiving party and independently unwraps the TR-31 key block. */
class EcdhExportApiTest {

    private fun test(block: suspend ApplicationTestBuilder.(HttpClient) -> Unit) =
        testApplication {
            val dir = createTempDirectory("ecdh-export-test")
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

    @Test
    fun `ECDH export wraps a working key for the receiving party`() = test { client ->
        val eccArn = client.control(
            "CreateKey",
            """{"KeyAttributes":{"KeyAlgorithm":"ECC_NIST_P256","KeyClass":"ASYMMETRIC_KEY_PAIR",
               "KeyUsage":"TR31_K3_ASYMMETRIC_KEY_FOR_KEY_AGREEMENT","KeyModesOfUse":{"DeriveKey":true}},"Exportable":true}""",
        ).json().getValue("Key").jsonObject.str("KeyArn")
        val emulatorCertificatePem = String(
            Base64.getDecoder().decode(
                client.control("GetPublicKeyCertificate", """{"KeyIdentifier":"$eccArn"}""")
                    .json().str("KeyCertificate")
            )
        )
        val emulatorPublic = EccKeyExchange.publicKeyFromCertificatePem(emulatorCertificatePem)

        val exportedKey = client.control(
            "CreateKey",
            """{"KeyAttributes":{"KeyAlgorithm":"AES_128","KeyClass":"SYMMETRIC_KEY",
               "KeyUsage":"TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
               "KeyModesOfUse":{"Encrypt":true,"Decrypt":true}},"Exportable":true}""",
        ).json().getValue("Key").jsonObject

        data class Case(
            val deriveKeyAlgorithm: String,
            val keyDerivationFunction: String,
            val expectedVersion: Char,
        )

        listOf(
            Case("AES_128", "ANSI_X963", 'D'),
            Case("TDES_2KEY", "NIST_SP800", 'B'),
        ).forEach { case ->
            val recipient = EccKeyExchange.generateKeyPair(KeyAlgorithm.ECC_NIST_P256)
            val recipientCertificate = EccKeyExchange.selfSignedCertificate(recipient, "External ECDH Recipient")
            val recipientCertificateBase64 = Base64.getEncoder().encodeToString(
                RsaKeyExchange.toPem(recipientCertificate).encodeToByteArray()
            )
            val sharedInfo = "0102030405060708".hexToBytes()

            val wrapped = client.control(
                "ExportKey",
                """
                {"ExportKeyIdentifier":"${exportedKey.str("KeyArn")}","KeyMaterial":{"DiffieHellmanTr31KeyBlock":{
                  "PrivateKeyIdentifier":"$eccArn",
                  "CertificateAuthorityPublicKeyIdentifier":"arn:aws:payment-cryptography:local:000000000000:key/ca00000000000000",
                  "PublicKeyCertificate":"$recipientCertificateBase64",
                  "DeriveKeyAlgorithm":"${case.deriveKeyAlgorithm}",
                  "KeyDerivationFunction":"${case.keyDerivationFunction}",
                  "KeyDerivationHashAlgorithm":"SHA_256",
                  "DerivationData":{"SharedInformation":"0102030405060708"},
                  "KeyBlockHeaders":{"KeyVersion":"A1","OptionalBlocks":{"KS":"ABC123"}}}}}
                """.trimIndent(),
            ).json().getValue("WrappedKey").jsonObject

            assertEquals("TR31_KEY_BLOCK", wrapped.str("WrappedKeyMaterialFormat"))
            assertEquals(eccArn, wrapped.str("WrappingKeyArn"))
            assertEquals(case.expectedVersion, wrapped.str("KeyMaterial").first())

            val sharedSecret = EccKeyExchange.sharedSecret(recipient.private, emulatorPublic)
            val kbpk = EccKeyExchange.deriveKey(
                sharedSecret,
                sharedInfo,
                case.keyDerivationFunction,
                "SHA_256",
                EccKeyExchange.deriveKeyLength(case.deriveKeyAlgorithm),
            )
            val unwrapped = try {
                if (case.expectedVersion == 'D') {
                    AesKeyBlock.unwrap(kbpk, wrapped.str("KeyMaterial"))
                        .let { it.header to it.key }
                } else {
                    TdesKeyBlock.unwrap(kbpk, wrapped.str("KeyMaterial"))
                        .let { it.header to it.key }
                }
            } finally {
                sharedSecret.fill(0)
                kbpk.fill(0)
            }

            assertEquals("D0", unwrapped.first.keyUsage)
            assertEquals("A1", unwrapped.first.keyVersionNumber)
            assertEquals("ABC123", unwrapped.first.optionalBlocks.single { it.id == "KS" }.data)
            assertEquals(
                exportedKey.str("KeyCheckValue"),
                Kcv.compute(KeyAlgorithm.AES_128, unwrapped.second),
            )
            unwrapped.second.fill(0)
        }
    }
}
