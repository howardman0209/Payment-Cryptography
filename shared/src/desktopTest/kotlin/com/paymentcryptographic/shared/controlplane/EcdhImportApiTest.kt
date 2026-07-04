package com.paymentcryptographic.shared.controlplane

import com.paymentcryptographic.shared.crypto.asym.EccKeyExchange
import com.paymentcryptographic.shared.crypto.asym.RsaKeyExchange
import com.paymentcryptographic.shared.crypto.hexToBytes
import com.paymentcryptographic.shared.crypto.keyblock.AesKeyBlock
import com.paymentcryptographic.shared.crypto.keyblock.KeyBlockHeader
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

/** ECDH (DiffieHellmanTr31KeyBlock) import — the test plays the sending party. */
class EcdhImportApiTest {

    private fun test(block: suspend ApplicationTestBuilder.(HttpClient) -> Unit) =
        testApplication {
            val dir = createTempDirectory("ecdh-test")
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
    fun `ECDH derived KBPK imports a TR-31 wrapped working key`() = test { client ->
        // Emulator side: create an ECC K3 key pair and fetch its public certificate.
        val eccArn = client.control(
            "CreateKey",
            """{"KeyAttributes":{"KeyAlgorithm":"ECC_NIST_P256","KeyClass":"ASYMMETRIC_KEY_PAIR",
               "KeyUsage":"TR31_K3_ASYMMETRIC_KEY_FOR_KEY_AGREEMENT","KeyModesOfUse":{"DeriveKey":true}},"Exportable":true}""",
        ).json().getValue("Key").jsonObject.str("KeyArn")
        val emulatorCertPem = String(
            Base64.getDecoder().decode(
                client.control("GetPublicKeyCertificate", """{"KeyIdentifier":"$eccArn"}""")
                    .json().str("KeyCertificate")
            )
        )
        val emulatorPublic = EccKeyExchange.publicKeyFromCertificatePem(emulatorCertPem)

        // Sender side: its own ECC key pair, derive the shared KBPK the same way.
        val sender = EccKeyExchange.generateKeyPair(KeyAlgorithm.ECC_NIST_P256)
        val senderCert = EccKeyExchange.selfSignedCertificate(sender, "Sender ECC")
        val sharedInfo = "0102030405060708".hexToBytes()
        val sharedSecret = EccKeyExchange.sharedSecret(sender.private, emulatorPublic)
        val kbpk = EccKeyExchange.deriveKey(sharedSecret, sharedInfo, "ANSI_X963", "SHA_256", 16)

        // Sender wraps a working key in a TR-31 (version D) block under the derived KBPK.
        val workingKey = "00112233445566778899AABBCCDDEEFF".hexToBytes()
        val header = KeyBlockHeader(
            versionId = 'D', keyUsage = "P0", algorithm = 'A', modeOfUse = 'B',
            keyVersionNumber = "00", exportability = 'E',
        )
        val keyBlock = AesKeyBlock.wrap(kbpk, header, workingKey)
        val senderCertB64 = Base64.getEncoder().encodeToString(RsaKeyExchange.toPem(senderCert).encodeToByteArray())

        val imported = client.control(
            "ImportKey",
            """
            {"KeyMaterial":{"DiffieHellmanTr31KeyBlock":{
              "PrivateKeyIdentifier":"$eccArn",
              "CertificateAuthorityPublicKeyIdentifier":"arn:aws:payment-cryptography:local:000000000000:key/ca00000000000000",
              "PublicKeyCertificate":"$senderCertB64",
              "DeriveKeyAlgorithm":"AES_128","KeyDerivationFunction":"ANSI_X963",
              "KeyDerivationHashAlgorithm":"SHA_256",
              "DerivationData":{"SharedInformation":"0102030405060708"},
              "WrappedKeyBlock":"$keyBlock"}}}
            """.trimIndent(),
        ).json().getValue("Key").jsonObject

        assertEquals(
            com.paymentcryptographic.shared.crypto.Kcv.compute(KeyAlgorithm.AES_128, workingKey),
            imported.str("KeyCheckValue"),
        )
        assertEquals("TR31_P0_PIN_ENCRYPTION_KEY", imported.getValue("KeyAttributes").jsonObject.str("KeyUsage"))
    }

    @Test
    fun `GetPublicKeyCertificate returns an EC certificate`() = test { client ->
        val eccArn = client.control(
            "CreateKey",
            """{"KeyAttributes":{"KeyAlgorithm":"ECC_NIST_P384","KeyClass":"ASYMMETRIC_KEY_PAIR",
               "KeyUsage":"TR31_K3_ASYMMETRIC_KEY_FOR_KEY_AGREEMENT","KeyModesOfUse":{"DeriveKey":true}},"Exportable":true}""",
        ).json().getValue("Key").jsonObject.str("KeyArn")
        val certPem = String(
            Base64.getDecoder().decode(
                client.control("GetPublicKeyCertificate", """{"KeyIdentifier":"$eccArn"}""").json().str("KeyCertificate")
            )
        )
        assertEquals("EC", EccKeyExchange.publicKeyFromCertificatePem(certPem).algorithm)
    }

    @Test
    fun `wrong shared information derives a different KBPK and fails to unwrap`() = test { client ->
        val eccArn = client.control(
            "CreateKey",
            """{"KeyAttributes":{"KeyAlgorithm":"ECC_NIST_P256","KeyClass":"ASYMMETRIC_KEY_PAIR",
               "KeyUsage":"TR31_K3_ASYMMETRIC_KEY_FOR_KEY_AGREEMENT","KeyModesOfUse":{"DeriveKey":true}},"Exportable":true}""",
        ).json().getValue("Key").jsonObject.str("KeyArn")
        val emulatorPublic = EccKeyExchange.publicKeyFromCertificatePem(
            String(Base64.getDecoder().decode(
                client.control("GetPublicKeyCertificate", """{"KeyIdentifier":"$eccArn"}""").json().str("KeyCertificate")
            ))
        )
        val sender = EccKeyExchange.generateKeyPair(KeyAlgorithm.ECC_NIST_P256)
        val senderCert = EccKeyExchange.selfSignedCertificate(sender, "Sender ECC")
        val kbpk = EccKeyExchange.deriveKey(
            EccKeyExchange.sharedSecret(sender.private, emulatorPublic), "0102030405060708".hexToBytes(),
            "ANSI_X963", "SHA_256", 16,
        )
        val keyBlock = AesKeyBlock.wrap(
            kbpk,
            KeyBlockHeader('D', "P0", 'A', 'B', "00", 'E'),
            "00112233445566778899AABBCCDDEEFF".hexToBytes(),
        )
        val senderCertB64 = Base64.getEncoder().encodeToString(RsaKeyExchange.toPem(senderCert).encodeToByteArray())

        val response = client.control(
            "ImportKey",
            """
            {"KeyMaterial":{"DiffieHellmanTr31KeyBlock":{
              "PrivateKeyIdentifier":"$eccArn",
              "CertificateAuthorityPublicKeyIdentifier":"arn:aws:payment-cryptography:local:000000000000:key/ca00000000000000",
              "PublicKeyCertificate":"$senderCertB64",
              "DeriveKeyAlgorithm":"AES_128","KeyDerivationFunction":"ANSI_X963",
              "KeyDerivationHashAlgorithm":"SHA_256",
              "DerivationData":{"SharedInformation":"FFFFFFFFFFFFFFFF"},
              "WrappedKeyBlock":"$keyBlock"}}}
            """.trimIndent(),
        )
        assertEquals(HttpStatusCode.BadRequest, response.status)
        assertEquals("ValidationException", response.json().str("__type"))
    }
}
