package com.paymentcryptography.shared.server

import com.paymentcryptography.shared.controlplane.ControlPlaneRouter
import com.paymentcryptography.shared.controlplane.ControlPlaneService
import com.paymentcryptography.shared.dataplane.DataPlaneService
import com.paymentcryptography.shared.dataplane.PinService
import com.paymentcryptography.shared.storage.HsmKeyStore
import com.paymentcryptography.shared.storage.createHsmDatabase
import com.paymentcryptography.shared.vault.Pkcs12KeyVault
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import io.ktor.server.testing.testApplication
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.io.path.createTempDirectory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class EmulatorAdminApiTest {

    @Test
    fun `status and capabilities require the emulator admin token`() = testApplication {
        val dir = createTempDirectory("admin-api-test")
        val database = createHsmDatabase(dir.resolve("hsm.db").toFile())
        val keyStore = HsmKeyStore(
            database,
            Pkcs12KeyVault(dir.resolve("kek.p12").toFile(), "test".toCharArray()),
        )
        application {
            hsmModule(
                ControlPlaneRouter(ControlPlaneService(database, keyStore)),
                DataPlaneService(keyStore),
                PinService(keyStore),
                adminToken = "test-admin-token",
                port = 9090,
            )
        }

        assertEquals(HttpStatusCode.Forbidden, client.get("/_emulator/status").status)

        val status = client.get("/_emulator/status") {
            header("X-Hsm-Admin-Token", "test-admin-token")
        }
        assertEquals(HttpStatusCode.OK, status.status)
        val statusJson = Json.parseToJsonElement(status.bodyAsText()).jsonObject
        assertTrue(statusJson.getValue("running").jsonPrimitive.content.toBoolean())
        assertEquals("9090", statusJson.getValue("port").jsonPrimitive.content)
        assertEquals("Payment Cryptography", statusJson.getValue("serviceName").jsonPrimitive.content)

        val capabilities = client.get("/_emulator/capabilities") {
            header("X-Hsm-Admin-Token", "test-admin-token")
        }
        assertEquals(HttpStatusCode.OK, capabilities.status)
        val items = Json.parseToJsonElement(capabilities.bodyAsText())
            .jsonObject.getValue("capabilities").jsonArray
        assertTrue(items.size >= 7)
        assertTrue(items.any { it.jsonObject.getValue("id").jsonPrimitive.content == "key-exchange" })
    }
}
