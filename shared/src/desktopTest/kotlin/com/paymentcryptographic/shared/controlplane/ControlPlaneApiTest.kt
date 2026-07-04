package com.paymentcryptographic.shared.controlplane

import com.paymentcryptographic.shared.dataplane.DataPlaneService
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
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.io.path.createTempDirectory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class ControlPlaneApiTest {

    private fun controlPlaneTest(block: suspend ApplicationTestBuilder.(HttpClient) -> Unit) =
        testApplication {
            val dir = createTempDirectory("cp-test")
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

    private suspend fun HttpClient.awsCall(operation: String, body: String): HttpResponse =
        post("/") {
            header("X-Amz-Target", "PaymentCryptographyControlPlane.$operation")
            header("Content-Type", "application/x-amz-json-1.0")
            setBody(body)
        }

    private suspend fun HttpResponse.json(): JsonObject =
        Json.parseToJsonElement(bodyAsText()).jsonObject

    private val createPekBody = """
        {
          "KeyAttributes": {
            "KeyAlgorithm": "TDES_2KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": "TR31_P0_PIN_ENCRYPTION_KEY",
            "KeyModesOfUse": {"Encrypt": true, "Decrypt": true, "Wrap": true, "Unwrap": true}
          },
          "Exportable": true
        }
    """.trimIndent()

    @Test
    fun `CreateKey returns AWS-shaped key`() = controlPlaneTest { client ->
        val response = client.awsCall("CreateKey", createPekBody)
        assertEquals(HttpStatusCode.OK, response.status)
        assertEquals("application/x-amz-json-1.0", response.headers["Content-Type"])

        val key = response.json().getValue("Key").jsonObject
        assertTrue(key.getValue("KeyArn").jsonPrimitive.content.startsWith("arn:aws:payment-cryptography:"))
        assertEquals("CREATE_COMPLETE", key.getValue("KeyState").jsonPrimitive.content)
        assertEquals("ANSI_X9_24", key.getValue("KeyCheckValueAlgorithm").jsonPrimitive.content)
        assertEquals(6, key.getValue("KeyCheckValue").jsonPrimitive.content.length)
        val modes = key.getValue("KeyAttributes").jsonObject.getValue("KeyModesOfUse").jsonObject
        assertTrue(modes.getValue("Encrypt").jsonPrimitive.boolean)
        assertEquals(false, modes.getValue("Sign").jsonPrimitive.boolean)
    }

    @Test
    fun `GetKey resolves key by alias`() = controlPlaneTest { client ->
        val arn = client.awsCall("CreateKey", createPekBody)
            .json().getValue("Key").jsonObject.getValue("KeyArn").jsonPrimitive.content

        client.awsCall("CreateAlias", """{"AliasName": "alias/test-pek", "KeyArn": "$arn"}""")
        val fetched = client.awsCall("GetKey", """{"KeyIdentifier": "alias/test-pek"}""")
        assertEquals(
            arn,
            fetched.json().getValue("Key").jsonObject.getValue("KeyArn").jsonPrimitive.content,
        )
    }

    @Test
    fun `DeleteKey marks key delete pending and RestoreKey reverts`() = controlPlaneTest { client ->
        val arn = client.awsCall("CreateKey", createPekBody)
            .json().getValue("Key").jsonObject.getValue("KeyArn").jsonPrimitive.content

        val deleted = client.awsCall("DeleteKey", """{"KeyIdentifier": "$arn"}""")
            .json().getValue("Key").jsonObject
        assertEquals("DELETE_PENDING", deleted.getValue("KeyState").jsonPrimitive.content)
        assertTrue(deleted.containsKey("DeletePendingTimestamp"))

        val restored = client.awsCall("RestoreKey", """{"KeyIdentifier": "$arn"}""")
            .json().getValue("Key").jsonObject
        assertEquals("CREATE_COMPLETE", restored.getValue("KeyState").jsonPrimitive.content)
    }

    @Test
    fun `ListKeys returns created keys`() = controlPlaneTest { client ->
        client.awsCall("CreateKey", createPekBody)
        client.awsCall("CreateKey", createPekBody)
        val keys = client.awsCall("ListKeys", "{}").json().getValue("Keys").jsonArray
        assertEquals(2, keys.size)
    }

    @Test
    fun `tag lifecycle round trip`() = controlPlaneTest { client ->
        val arn = client.awsCall("CreateKey", createPekBody)
            .json().getValue("Key").jsonObject.getValue("KeyArn").jsonPrimitive.content

        client.awsCall(
            "TagResource",
            """{"ResourceArn": "$arn", "Tags": [{"Key": "env", "Value": "test"}, {"Key": "team", "Value": "pay"}]}""",
        )
        client.awsCall("UntagResource", """{"ResourceArn": "$arn", "TagKeys": ["team"]}""")

        val tags = client.awsCall("ListTagsForResource", """{"ResourceArn": "$arn"}""")
            .json().getValue("Tags").jsonArray
        assertEquals(1, tags.size)
        assertEquals("env", tags[0].jsonObject.getValue("Key").jsonPrimitive.content)
    }

    @Test
    fun `unknown key returns ResourceNotFoundException`() = controlPlaneTest { client ->
        val response = client.awsCall(
            "GetKey",
            """{"KeyIdentifier": "arn:aws:payment-cryptography:local:000000000000:key/nonexistent00000"}""",
        )
        assertEquals(HttpStatusCode.BadRequest, response.status)
        assertEquals(
            "ResourceNotFoundException",
            response.json().getValue("__type").jsonPrimitive.content,
        )
    }

    @Test
    fun `asymmetric algorithms are rejected for now`() = controlPlaneTest { client ->
        val response = client.awsCall(
            "CreateKey",
            createPekBody.replace("TDES_2KEY", "RSA_2048"),
        )
        assertEquals(HttpStatusCode.BadRequest, response.status)
        assertEquals(
            "ValidationException",
            response.json().getValue("__type").jsonPrimitive.content,
        )
    }

    @Test
    fun `unknown operation returns error`() = controlPlaneTest { client ->
        val response = client.awsCall("FrobnicateKey", "{}")
        assertEquals(HttpStatusCode.BadRequest, response.status)
        assertEquals(
            "UnknownOperationException",
            response.json().getValue("__type").jsonPrimitive.content,
        )
    }
}
