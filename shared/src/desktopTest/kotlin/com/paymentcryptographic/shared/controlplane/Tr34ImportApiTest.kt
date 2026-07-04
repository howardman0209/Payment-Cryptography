package com.paymentcryptographic.shared.controlplane

import com.paymentcryptographic.shared.crypto.Kcv
import com.paymentcryptographic.shared.crypto.asym.RsaKeyExchange
import com.paymentcryptographic.shared.crypto.asym.Tr34KeyToken
import com.paymentcryptographic.shared.crypto.hexToBytes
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

/** TR-34 two-pass key import — the test plays the external KDH. */
class Tr34ImportApiTest {

    private fun test(block: suspend ApplicationTestBuilder.(HttpClient) -> Unit) =
        testApplication {
            val dir = createTempDirectory("tr34-test")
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
    fun `TR-34 two-pass import recovers the KEK`() = test { client ->
        // KRD side: obtain the wrapping certificate + import token.
        val params = client.control(
            "GetParametersForImport",
            """{"KeyMaterialType":"TR34_KEY_BLOCK","WrappingKeyAlgorithm":"RSA_2048"}""",
        ).json()
        val token = params.str("ImportToken")
        val krdCertPem = String(Base64.getDecoder().decode(params.str("WrappingKeyCertificate")))
        val krdCert = RsaKeyExchange.certificateFromPem(krdCertPem)

        // KDH side: sign with its own key pair, wrap the KEK in a TR-34 token.
        val kdh = RsaKeyExchange.generateKeyPair(2048)
        val kdhCert = RsaKeyExchange.selfSignedCertificate(kdh, "External KDH")
        val kekBytes = "0123456789ABCDEFFEDCBA9876543210".hexToBytes()
        val header = "D0112K0AB00E0000"
        val nonce = "167EB0E72781E4940112233445566778".hexToBytes()
        val tr34Token = Tr34KeyToken.wrap(kekBytes, header, krdCert, kdh.private, kdhCert, nonce)

        val signingCertB64 = Base64.getEncoder().encodeToString(RsaKeyExchange.toPem(kdhCert).encodeToByteArray())
        val imported = client.control(
            "ImportKey",
            """
            {"KeyMaterial":{"Tr34KeyBlock":{
              "CertificateAuthorityPublicKeyIdentifier":"arn:aws:payment-cryptography:local:000000000000:key/kdhca000000000000",
              "ImportToken":"$token","KeyBlockFormat":"X9_TR34_2012",
              "RandomNonce":"${nonce.toHexUpper()}",
              "SigningKeyCertificate":"$signingCertB64",
              "WrappedKeyBlock":"${tr34Token.toHexUpper()}"}}}
            """.trimIndent(),
        ).json().getValue("Key").jsonObject

        assertEquals(Kcv.compute(KeyAlgorithm.AES_128, kekBytes), imported.str("KeyCheckValue"))
        assertEquals("EXTERNAL", imported.str("KeyOrigin"))
        assertEquals("AES_128", imported.getValue("KeyAttributes").jsonObject.str("KeyAlgorithm"))
        assertEquals("TR31_K0_KEY_ENCRYPTION_KEY", imported.getValue("KeyAttributes").jsonObject.str("KeyUsage"))
    }

    @Test
    fun `mismatched nonce is rejected`() = test { client ->
        val params = client.control(
            "GetParametersForImport",
            """{"KeyMaterialType":"TR34_KEY_BLOCK","WrappingKeyAlgorithm":"RSA_2048"}""",
        ).json()
        val token = params.str("ImportToken")
        val krdCert = RsaKeyExchange.certificateFromPem(String(Base64.getDecoder().decode(params.str("WrappingKeyCertificate"))))
        val kdh = RsaKeyExchange.generateKeyPair(2048)
        val kdhCert = RsaKeyExchange.selfSignedCertificate(kdh, "External KDH")
        val tr34Token = Tr34KeyToken.wrap(
            "0123456789ABCDEFFEDCBA9876543210".hexToBytes(), "D0112K0AB00E0000",
            krdCert, kdh.private, kdhCert, "167EB0E72781E4940112233445566778".hexToBytes(),
        )
        val signingCertB64 = Base64.getEncoder().encodeToString(RsaKeyExchange.toPem(kdhCert).encodeToByteArray())

        val response = client.control(
            "ImportKey",
            """
            {"KeyMaterial":{"Tr34KeyBlock":{
              "CertificateAuthorityPublicKeyIdentifier":"arn:aws:payment-cryptography:local:000000000000:key/kdhca000000000000",
              "ImportToken":"$token","RandomNonce":"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
              "SigningKeyCertificate":"$signingCertB64","WrappedKeyBlock":"${tr34Token.toHexUpper()}"}}}
            """.trimIndent(),
        )
        assertEquals(HttpStatusCode.BadRequest, response.status)
        assertEquals("ValidationException", response.json().str("__type"))
    }

    @Test
    fun `TR-34 requires RSA_2048 wrapping key`() = test { client ->
        val response = client.control(
            "GetParametersForImport",
            """{"KeyMaterialType":"TR34_KEY_BLOCK","WrappingKeyAlgorithm":"RSA_4096"}""",
        )
        assertEquals(HttpStatusCode.BadRequest, response.status)
        assertEquals("ValidationException", response.json().str("__type"))
    }
}
