package com.paymentcryptography.shared.controlplane

import com.paymentcryptography.shared.crypto.keyblock.KeyBlockHeader
import com.paymentcryptography.shared.crypto.Kcv
import com.paymentcryptography.shared.crypto.keyblock.AesKeyBlock
import com.paymentcryptography.shared.crypto.keyblock.TdesKeyBlock
import com.paymentcryptography.shared.dataplane.DataPlaneService
import com.paymentcryptography.shared.dataplane.PinService
import com.paymentcryptography.shared.server.hsmModule
import com.paymentcryptography.shared.storage.HsmKeyStore
import com.paymentcryptography.shared.storage.createHsmDatabase
import com.paymentcryptography.shared.vault.Pkcs12KeyVault
import com.paymentcryptography.shared.model.KeyAlgorithm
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
import kotlin.test.assertTrue

class ImportExportApiTest {

    private fun test(block: suspend ApplicationTestBuilder.(HttpClient) -> Unit) =
        testApplication {
            val dir = createTempDirectory("impexp-test")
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

    private fun testWithKeyStore(block: suspend ApplicationTestBuilder.(HttpClient, HsmKeyStore) -> Unit) =
        testApplication {
            val dir = createTempDirectory("impexp-store-test")
            val database = createHsmDatabase(dir.resolve("hsm.db").toFile())
            val keyStore = HsmKeyStore(database, Pkcs12KeyVault(dir.resolve("kek.p12").toFile(), "test".toCharArray()))
            application {
                hsmModule(
                    ControlPlaneRouter(ControlPlaneService(database, keyStore)),
                    DataPlaneService(keyStore),
                    PinService(keyStore),
                )
            }
            block(client, keyStore)
        }

    private suspend fun HttpResponse.json(): JsonObject = Json.parseToJsonElement(bodyAsText()).jsonObject
    private fun JsonObject.str(key: String) = getValue(key).jsonPrimitive.content

    private suspend fun HttpClient.control(operation: String, body: String): HttpResponse =
        post("/") {
            header("X-Amz-Target", "PaymentCryptographyControlPlane.$operation")
            setBody(body)
        }

    private suspend fun HttpClient.createKey(algorithm: String, usage: String, modes: String, exportable: Boolean = true): JsonObject =
        control("CreateKey", """
            {"KeyAttributes":{"KeyAlgorithm":"$algorithm","KeyClass":"SYMMETRIC_KEY","KeyUsage":"$usage",
             "KeyModesOfUse":{$modes}},"Exportable":$exportable}
        """.trimIndent()).json().getValue("Key").jsonObject

    @Test
    fun `export a working key under an AES KEK then import it back`() = test { client ->
        val kek = client.createKey("AES_256", "TR31_K1_KEY_BLOCK_PROTECTION_KEY", """"Wrap":true,"Unwrap":true""")
            .str("KeyArn")
        val pek = client.createKey("TDES_2KEY", "TR31_P0_PIN_ENCRYPTION_KEY", """"Encrypt":true,"Decrypt":true,"Wrap":true,"Unwrap":true""")
        val pekArn = pek.str("KeyArn")
        val pekKcv = pek.str("KeyCheckValue")

        // Export the PEK as a TR-31 key block wrapped under the KEK.
        val exported = client.control("ExportKey", """
            {"ExportKeyIdentifier":"$pekArn","KeyMaterial":{"Tr31KeyBlock":{"WrappingKeyIdentifier":"$kek"}}}
        """.trimIndent()).json().getValue("WrappedKey").jsonObject
        assertEquals("TR31_KEY_BLOCK", exported.str("WrappedKeyMaterialFormat"))
        val keyBlock = exported.str("KeyMaterial")
        assertTrue(keyBlock.startsWith("D"), "Expected a version D key block")
        assertTrue(keyBlock.substring(5, 7) == "P0", "Header should carry the P0 usage")

        // Import it back under the same KEK; the imported key must have the same KCV.
        val imported = client.control("ImportKey", """
            {"KeyMaterial":{"Tr31KeyBlock":{"WrappingKeyIdentifier":"$kek","WrappedKeyBlock":"$keyBlock"}}}
        """.trimIndent()).json().getValue("Key").jsonObject
        assertEquals(pekKcv, imported.str("KeyCheckValue"))
        assertEquals("EXTERNAL", imported.str("KeyOrigin"))
        assertEquals("TR31_P0_PIN_ENCRYPTION_KEY", imported.getValue("KeyAttributes").jsonObject.str("KeyUsage"))
        assertEquals("TDES_2KEY", imported.getValue("KeyAttributes").jsonObject.str("KeyAlgorithm"))
    }

    @Test
    fun `export under a TDES KEK produces a version B block that imports back`() = test { client ->
        val kek = client.createKey("TDES_2KEY", "TR31_K1_KEY_BLOCK_PROTECTION_KEY", """"Wrap":true,"Unwrap":true""")
            .str("KeyArn")
        val bdk = client.createKey("TDES_2KEY", "TR31_B0_BASE_DERIVATION_KEY", """"DeriveKey":true""")
        val bdkArn = bdk.str("KeyArn")
        val bdkKcv = bdk.str("KeyCheckValue")

        val keyBlock = client.control("ExportKey", """
            {"ExportKeyIdentifier":"$bdkArn","KeyMaterial":{"Tr31KeyBlock":{"WrappingKeyIdentifier":"$kek"}}}
        """.trimIndent()).json().getValue("WrappedKey").jsonObject.str("KeyMaterial")
        assertTrue(keyBlock.startsWith("B"), "Expected a version B key block, got ${keyBlock.take(1)}")

        val imported = client.control("ImportKey", """
            {"KeyMaterial":{"Tr31KeyBlock":{"WrappingKeyIdentifier":"$kek","WrappedKeyBlock":"$keyBlock"}}}
        """.trimIndent()).json().getValue("Key").jsonObject
        assertEquals(bdkKcv, imported.str("KeyCheckValue"))
        assertEquals("TR31_B0_BASE_DERIVATION_KEY", imported.getValue("KeyAttributes").jsonObject.str("KeyUsage"))
        assertEquals("TDES_2KEY", imported.getValue("KeyAttributes").jsonObject.str("KeyAlgorithm"))
    }

    @Test
    fun `TR-31 export applies requested key block headers`() = test { client ->
        val kek = client.createKey("AES_128", "TR31_K1_KEY_BLOCK_PROTECTION_KEY", """"Wrap":true,"Unwrap":true""")
            .str("KeyArn")
        val key = client.createKey(
            "AES_128",
            "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
            """"Encrypt":true,"Decrypt":true""",
        )
        val keyBlock = client.control(
            "ExportKey",
            """
            {"ExportKeyIdentifier":"${key.str("KeyArn")}","KeyMaterial":{"Tr31KeyBlock":{
              "WrappingKeyIdentifier":"$kek","KeyBlockHeaders":{
                "KeyExportability":"SENSITIVE","KeyModesOfUse":{"Decrypt":true},
                "KeyVersion":"C3","OptionalBlocks":{"KS":"ABC123","TS":"9"}}}}}
            """.trimIndent(),
        ).json().getValue("WrappedKey").jsonObject.str("KeyMaterial")

        val header = KeyBlockHeader.parse(keyBlock)
        assertEquals('D', header.modeOfUse)
        assertEquals('S', header.exportability)
        assertEquals("C3", header.keyVersionNumber)
        assertEquals("ABC123", header.optionalBlocks.single { it.id == "KS" }.data)
        assertEquals("9", header.optionalBlocks.single { it.id == "TS" }.data)
    }

    @Test
    fun `DUKPT initial keys export as transient B1 TR-31 blocks`() = testWithKeyStore { client, keyStore ->
        data class Case(
            val bdkAlgorithm: String,
            val kekAlgorithm: String,
            val ksn: String,
            val expectedVersion: Char,
            val expectedAlgorithm: Char,
            val expectedKcvAlgorithm: String,
        )

        listOf(
            Case("TDES_2KEY", "TDES_2KEY", "FFFF9876543210E00000", 'B', 'T', "ANSI_X9_24"),
            Case("AES_128", "AES_128", "123456789012345600000000", 'D', 'A', "CMAC"),
        ).forEach { case ->
            val kekArn = client.createKey(
                case.kekAlgorithm,
                "TR31_K1_KEY_BLOCK_PROTECTION_KEY",
                """"Wrap":true,"Unwrap":true""",
            ).str("KeyArn")
            val bdkArn = client.createKey(
                case.bdkAlgorithm,
                "TR31_B0_BASE_DERIVATION_KEY",
                """"DeriveKey":true""",
            ).str("KeyArn")

            val wrapped = client.control(
                "ExportKey",
                """
                {"ExportKeyIdentifier":"$bdkArn",
                 "ExportAttributes":{"ExportDukptInitialKey":{"KeySerialNumber":"${case.ksn}"}},
                 "KeyMaterial":{"Tr31KeyBlock":{"WrappingKeyIdentifier":"$kekArn"}}}
                """.trimIndent(),
            ).json().getValue("WrappedKey").jsonObject

            val kekMaterial = keyStore.keyMaterial(kekArn)
            val unwrapped = try {
                if (case.expectedVersion == 'D') {
                    AesKeyBlock.unwrap(kekMaterial, wrapped.str("KeyMaterial"))
                        .let { it.header to it.key }
                } else {
                    TdesKeyBlock.unwrap(kekMaterial, wrapped.str("KeyMaterial"))
                        .let { it.header to it.key }
                }
            } finally {
                kekMaterial.fill(0)
            }

            assertEquals("B1", unwrapped.first.keyUsage)
            assertEquals(case.expectedAlgorithm, unwrapped.first.algorithm)
            assertEquals('X', unwrapped.first.modeOfUse)
            assertEquals('S', unwrapped.first.exportability)
            assertEquals(case.expectedKcvAlgorithm, wrapped.str("KeyCheckValueAlgorithm"))
            assertEquals(
                wrapped.str("KeyCheckValue"),
                Kcv.compute(KeyAlgorithm.valueOf(case.bdkAlgorithm), unwrapped.second),
            )
            unwrapped.second.fill(0)
        }
    }

    @Test
    fun `imported key is usable for data operations`() = test { client ->
        val kek = client.createKey("AES_128", "TR31_K0_KEY_ENCRYPTION_KEY", """"Wrap":true,"Unwrap":true""").str("KeyArn")
        val dek = client.createKey("AES_128", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", """"Encrypt":true,"Decrypt":true,"Wrap":true,"Unwrap":true""")
        val dekArn = dek.str("KeyArn")

        val keyBlock = client.control("ExportKey", """
            {"ExportKeyIdentifier":"$dekArn","KeyMaterial":{"Tr31KeyBlock":{"WrappingKeyIdentifier":"$kek"}}}
        """.trimIndent()).json().getValue("WrappedKey").jsonObject.str("KeyMaterial")

        val importedArn = client.control("ImportKey", """
            {"KeyMaterial":{"Tr31KeyBlock":{"WrappingKeyIdentifier":"$kek","WrappedKeyBlock":"$keyBlock"}}}
        """.trimIndent()).json().getValue("Key").jsonObject.str("KeyArn")

        // Encrypt with the original key, decrypt with the imported copy -> same plaintext.
        val plain = "00112233445566778899AABBCCDDEEFF"
        val cipher = client.post("/keys/${dekArn.enc()}/encrypt") {
            header("Content-Type", "application/json")
            setBody("""{"PlainText":"$plain","EncryptionAttributes":{"Symmetric":{"Mode":"ECB"}}}""")
        }.json().str("CipherText")
        val decrypted = client.post("/keys/${importedArn.enc()}/decrypt") {
            header("Content-Type", "application/json")
            setBody("""{"CipherText":"$cipher","DecryptionAttributes":{"Symmetric":{"Mode":"ECB"}}}""")
        }.json().str("PlainText")
        assertEquals(plain, decrypted)
    }

    @Test
    fun `tampered key block fails import`() = test { client ->
        val kek = client.createKey("AES_128", "TR31_K1_KEY_BLOCK_PROTECTION_KEY", """"Wrap":true,"Unwrap":true""").str("KeyArn")
        val dekArn = client.createKey("AES_128", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", """"Encrypt":true,"Decrypt":true""").str("KeyArn")
        val keyBlock = client.control("ExportKey", """
            {"ExportKeyIdentifier":"$dekArn","KeyMaterial":{"Tr31KeyBlock":{"WrappingKeyIdentifier":"$kek"}}}
        """.trimIndent()).json().getValue("WrappedKey").jsonObject.str("KeyMaterial")
        val tampered = keyBlock.dropLast(1) + if (keyBlock.last() == '0') '1' else '0'

        val response = client.control("ImportKey", """
            {"KeyMaterial":{"Tr31KeyBlock":{"WrappingKeyIdentifier":"$kek","WrappedKeyBlock":"$tampered"}}}
        """.trimIndent())
        assertEquals(HttpStatusCode.BadRequest, response.status)
        assertEquals("ValidationException", response.json().str("__type"))
    }

    @Test
    fun `non-KEK wrapping key is rejected`() = test { client ->
        val notKek = client.createKey("AES_128", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", """"Encrypt":true,"Decrypt":true""").str("KeyArn")
        val target = client.createKey("AES_128", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", """"Encrypt":true,"Decrypt":true""").str("KeyArn")
        val response = client.control("ExportKey", """
            {"ExportKeyIdentifier":"$target","KeyMaterial":{"Tr31KeyBlock":{"WrappingKeyIdentifier":"$notKek"}}}
        """.trimIndent())
        assertEquals(HttpStatusCode.BadRequest, response.status)
        assertEquals("ValidationException", response.json().str("__type"))
    }

    private fun String.enc() = encodeURLPathPart()
}
