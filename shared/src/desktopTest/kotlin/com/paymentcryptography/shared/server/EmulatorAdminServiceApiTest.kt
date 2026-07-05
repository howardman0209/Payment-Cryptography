package com.paymentcryptography.shared.server

import com.paymentcryptography.shared.ClearKeyMaterial
import com.paymentcryptography.shared.CryptoTrace
import com.paymentcryptography.shared.ImportClearKeyResponse
import com.paymentcryptography.shared.controlplane.AwsJson
import com.paymentcryptography.shared.controlplane.ControlPlaneRouter
import com.paymentcryptography.shared.controlplane.ControlPlaneService
import com.paymentcryptography.shared.crypto.Kcv
import com.paymentcryptography.shared.crypto.hexToBytes
import com.paymentcryptography.shared.dataplane.DataPlaneService
import com.paymentcryptography.shared.dataplane.PinService
import com.paymentcryptography.shared.model.KeyAlgorithm
import com.paymentcryptography.shared.storage.HsmKeyStore
import com.paymentcryptography.shared.storage.createHsmDatabase
import com.paymentcryptography.shared.vault.Pkcs12KeyVault
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.http.encodeURLPathPart
import io.ktor.server.testing.testApplication
import java.io.File
import kotlin.io.path.createTempDirectory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class EmulatorAdminServiceApiTest {

    @Test
    fun `clear-key import reveal and mask round trip through admin endpoints`() {
        val dir = createTempDirectory("admin-service")
        val database = createHsmDatabase(dir.resolve("hsm.db").toFile())
        val keyStore = HsmKeyStore(database, Pkcs12KeyVault(File(dir.toFile(), "kek.p12"), "test".toCharArray()))

        try {
            testApplication {
                application {
                    hsmModule(
                        controlPlane = ControlPlaneRouter(ControlPlaneService(database, keyStore)),
                        dataPlane = DataPlaneService(keyStore),
                        pinService = PinService(keyStore),
                        adminToken = ADMIN_TOKEN,
                        adminService = EmulatorAdminService(keyStore, database),
                    )
                }

                // Import a known clear AES-128 key.
                val clearHex = "00112233445566778899AABBCCDDEEFF"
                val imported = client.post("/_emulator/keys/import-clear") {
                    adminToken()
                    contentType(ContentType.Application.Json)
                    setBody(
                        """{"ClearKeyHex":"$clearHex","KeyAlgorithm":"AES_128","KeyUsage":"TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
                           "KeyModesOfUse":{"Encrypt":true,"Decrypt":true},"Alias":"alias/clear-dek"}""",
                    )
                }.bodyAsText().decode<ImportClearKeyResponse>()
                assertEquals(Kcv.compute(KeyAlgorithm.AES_128, clearHex.hexToBytes()), imported.keyCheckValue)
                assertEquals("CMAC", imported.keyCheckValueAlgorithm)

                // Masked by default: raw key absent, structure preserved.
                val masked = client.get("/_emulator/keys/${imported.keyArn.encodeURLPathPart()}/material") { adminToken() }
                    .bodyAsText().decode<ClearKeyMaterial>()
                assertFalse(masked.revealed)
                assertEquals("", masked.clearKey.rawValue)
                assertFalse(masked.clearKey.maskedValue.contains(clearHex))
                assertTrue(masked.clearKey.maskedValue.contains("16 bytes"))
                assertEquals(imported.keyCheckValue, masked.keyCheckValue)

                // Reveal returns the exact clear key; wrapped-at-rest differs from the clear key.
                val revealed = client.get("/_emulator/keys/${imported.keyArn.encodeURLPathPart()}/material?reveal=true") { adminToken() }
                    .bodyAsText().decode<ClearKeyMaterial>()
                assertTrue(revealed.revealed)
                assertEquals(clearHex, revealed.clearKey.rawValue)
                assertFalse(revealed.wrappedKey.rawValue.equals(clearHex, ignoreCase = true))

                // Alias resolves to the imported key.
                val viaAlias = client.get("/_emulator/keys/alias%2Fclear-dek/material") { adminToken() }
                    .bodyAsText().decode<ClearKeyMaterial>()
                assertEquals(imported.keyArn, viaAlias.keyArn)
            }
        } finally {
            database.close()
        }
    }

    @Test
    fun `import validates key length and admin endpoints require the token`() {
        val dir = createTempDirectory("admin-service-guard")
        val database = createHsmDatabase(dir.resolve("hsm.db").toFile())
        val keyStore = HsmKeyStore(database, Pkcs12KeyVault(File(dir.toFile(), "kek.p12"), "test".toCharArray()))

        try {
            testApplication {
                application {
                    hsmModule(
                        controlPlane = ControlPlaneRouter(ControlPlaneService(database, keyStore)),
                        dataPlane = DataPlaneService(keyStore),
                        pinService = PinService(keyStore),
                        adminToken = ADMIN_TOKEN,
                        adminService = EmulatorAdminService(keyStore, database),
                    )
                }

                // Wrong length for AES_256.
                val badLength = client.post("/_emulator/keys/import-clear") {
                    adminToken()
                    contentType(ContentType.Application.Json)
                    setBody(
                        """{"ClearKeyHex":"00112233445566778899AABBCCDDEEFF","KeyAlgorithm":"AES_256",
                           "KeyUsage":"TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY","KeyModesOfUse":{"Encrypt":true}}""",
                    )
                }
                assertEquals(HttpStatusCode.BadRequest, badLength.status)
                assertTrue(badLength.bodyAsText().contains("ValidationException"))

                // Missing admin token is rejected.
                val noToken = client.post("/_emulator/keys/import-clear") {
                    contentType(ContentType.Application.Json)
                    setBody(
                        """{"ClearKeyHex":"00112233445566778899AABBCCDDEEFF","KeyAlgorithm":"AES_128",
                           "KeyUsage":"TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY","KeyModesOfUse":{"Encrypt":true}}""",
                    )
                }
                assertEquals(HttpStatusCode.Forbidden, noToken.status)

                // Unknown key material request routes to the handler and returns 404.
                val missing = client.get("/_emulator/keys/missingkey123/material") { adminToken() }
                assertEquals(HttpStatusCode.NotFound, missing.status)
                assertTrue(missing.bodyAsText().contains("Key not found"))
            }
        } finally {
            database.close()
        }
    }

    @Test
    fun `crypto trace captures the clear key and masks it until revealed`() {
        val dir = createTempDirectory("crypto-trace")
        val database = createHsmDatabase(dir.resolve("hsm.db").toFile())
        val keyStore = HsmKeyStore(database, Pkcs12KeyVault(File(dir.toFile(), "kek.p12"), "test".toCharArray()))

        try {
            testApplication {
                application {
                    hsmModule(
                        controlPlane = ControlPlaneRouter(ControlPlaneService(database, keyStore)),
                        dataPlane = DataPlaneService(keyStore),
                        pinService = PinService(keyStore),
                        adminToken = ADMIN_TOKEN,
                        requestLogRepository = RequestLogRepository(database, keyStore),
                        adminService = EmulatorAdminService(keyStore, database),
                        cryptoTraceStore = CryptoTraceStore(),
                    )
                }

                val clearHex = "00112233445566778899AABBCCDDEEFF"
                val imported = client.post("/_emulator/keys/import-clear") {
                    adminToken()
                    contentType(ContentType.Application.Json)
                    setBody(
                        """{"ClearKeyHex":"$clearHex","KeyAlgorithm":"AES_128","KeyUsage":"TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
                           "KeyModesOfUse":{"Encrypt":true,"Decrypt":true}}""",
                    )
                }.bodyAsText().decode<ImportClearKeyResponse>()

                // Encrypt one block with tracing enabled (admin token + X-Hsm-Trace).
                val encrypt = client.post("/keys/${imported.keyArn.encodeURLPathPart()}/encrypt") {
                    adminToken()
                    header("X-Hsm-Trace", "true")
                    contentType(ContentType.Application.Json)
                    setBody("""{"PlainText":"$clearHex","EncryptionAttributes":{"Symmetric":{"Mode":"ECB"}}}""")
                }
                assertEquals(HttpStatusCode.OK, encrypt.status)
                val requestId = encrypt.headers[REQUEST_ID_HEADER]!!

                // Masked trace: the step exists but the clear key is withheld.
                val masked = client.get("/_emulator/requests/$requestId/trace") { adminToken() }
                    .bodyAsText().decode<CryptoTrace>()
                assertFalse(masked.revealed)
                val maskedKey = masked.steps.single().inputs.single { it.label == "Clear key" }
                assertEquals("", maskedKey.rawValue)
                assertFalse(maskedKey.maskedValue.contains(clearHex))

                // Revealed trace: the exact clear key and result are shown.
                val revealed = client.get("/_emulator/requests/$requestId/trace?reveal=true") { adminToken() }
                    .bodyAsText().decode<CryptoTrace>()
                assertTrue(revealed.revealed)
                assertEquals(clearHex, revealed.steps.single().inputs.single { it.label == "Clear key" }.rawValue)
                assertTrue(revealed.steps.single().outputs.single().rawValue.isNotEmpty())

                // Without the trace header, no trace is captured.
                val plain = client.post("/keys/${imported.keyArn.encodeURLPathPart()}/encrypt") {
                    adminToken()
                    contentType(ContentType.Application.Json)
                    setBody("""{"PlainText":"$clearHex","EncryptionAttributes":{"Symmetric":{"Mode":"ECB"}}}""")
                }
                val plainId = plain.headers[REQUEST_ID_HEADER]!!
                assertEquals(HttpStatusCode.NotFound, client.get("/_emulator/requests/$plainId/trace") { adminToken() }.status)
            }
        } finally {
            database.close()
        }
    }

    private fun io.ktor.client.request.HttpRequestBuilder.adminToken() {
        header("X-Hsm-Admin-Token", ADMIN_TOKEN)
    }

    private inline fun <reified T> String.decode(): T = AwsJson.decodeFromString(this)

    private companion object {
        const val ADMIN_TOKEN = "admin-service-token"
    }
}
