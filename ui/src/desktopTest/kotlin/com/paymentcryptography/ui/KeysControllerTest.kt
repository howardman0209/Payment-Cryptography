package com.paymentcryptography.ui

import com.paymentcryptography.shared.ClearKeyMaterial
import com.paymentcryptography.shared.EmulatorCapability
import com.paymentcryptography.shared.EmulatorStatus
import com.paymentcryptography.shared.RequestLogDetail
import com.paymentcryptography.shared.RequestLogSummary
import com.paymentcryptography.shared.Sensitivity
import com.paymentcryptography.shared.SensitiveValue
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class KeysControllerTest {

    @Test
    fun `select loads detail and masked material then reveals exact clear key`() = runBlocking {
        val controller = KeysController(FakeKeyGateway())

        controller.refresh()
        assertEquals(2, controller.state.value.keys.size)

        controller.select("arn/aes")
        val afterSelect = controller.state.value
        assertEquals("AES_128", afterSelect.detail!!.key.algorithm)
        assertFalse(afterSelect.material!!.revealed)
        assertEquals("", afterSelect.material!!.clearKey.rawValue)
        assertTrue(afterSelect.detail!!.awsJson.contains("KeyArn"))

        controller.setMaterialReveal(true)
        val revealed = controller.state.value.material!!
        assertTrue(revealed.revealed)
        assertEquals("00112233445566778899AABBCCDDEEFF", revealed.clearKey.rawValue)
    }

    @Test
    fun `asymmetric key exposes a note and no clear material`() = runBlocking {
        val controller = KeysController(FakeKeyGateway())
        controller.select("arn/ecc")
        assertNotNull(controller.state.value.materialNote)
        assertNull(controller.state.value.material)
    }

    @Test
    fun `silent refresh keeps keys on failure`() = runBlocking {
        val gateway = FakeKeyGateway()
        val controller = KeysController(gateway)
        controller.refresh()
        gateway.fail = true
        controller.refresh(silent = true)
        assertEquals(2, controller.state.value.keys.size)
        assertNull(controller.state.value.errorMessage)
    }

    @Test
    fun `createKey refreshes inventory and opens the new key`() = runBlocking {
        val gateway = FakeKeyGateway()
        val controller = KeysController(gateway)
        val ok = controller.createKey(CreateKeyForm("AES_128", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", setOf("Encrypt"), true, true))
        assertTrue(ok)
        assertEquals("arn/new", controller.state.value.selectedArn)
        assertTrue(controller.state.value.keys.any { it.keyArn == "arn/new" })
        assertNull(controller.state.value.createError)
    }

    @Test
    fun `importClearKey failure surfaces createError and returns false`() = runBlocking {
        val gateway = FakeKeyGateway().apply { failCreate = true }
        val controller = KeysController(gateway)
        val request = com.paymentcryptography.shared.ImportClearKeyRequest(
            ClearKeyHex = "00", KeyAlgorithm = com.paymentcryptography.shared.model.KeyAlgorithm.AES_128,
            KeyUsage = com.paymentcryptography.shared.model.KeyUsage.TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY,
            KeyModesOfUse = com.paymentcryptography.shared.model.KeyModesOfUse(Encrypt = true),
        )
        val ok = controller.importClearKey(request)
        assertNotNull(controller.state.value.createError)
        assertFalse(ok)
    }

    @Test
    fun `alias and tag round trip through the selected key`() = runBlocking {
        val controller = KeysController(FakeKeyGateway())
        controller.select("arn/aes")
        controller.addAlias("alias/pek")
        controller.addTag("env", "test")
        assertTrue(controller.state.value.aliases.contains("alias/pek"))
        assertEquals("test", controller.state.value.tags["env"])
        controller.removeAlias("alias/pek")
        controller.removeTag("env")
        assertTrue(controller.state.value.aliases.isEmpty())
        assertTrue(controller.state.value.tags.isEmpty())
    }

    @Test
    fun `lifecycle stop updates selected detail`() = runBlocking {
        val controller = KeysController(FakeKeyGateway())
        controller.select("arn/aes")
        assertTrue(controller.state.value.detail!!.key.enabled)
        controller.lifecycle("StopKeyUsage")
        assertFalse(controller.state.value.detail!!.key.enabled)
    }

    private class FakeKeyGateway : HsmGateway {
        var fail = false
        var failCreate = false
        private val created = mutableListOf<KeyRow>()
        private val newKey = KeyRow("arn/new", "AES_128", "SYMMETRIC_KEY", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
            listOf("Encrypt"), "CREATE_COMPLETE", true, true, "AWS_PAYMENT_CRYPTOGRAPHY", "AABBCC")

        private val aes = KeyRow("arn/aes", "AES_128", "SYMMETRIC_KEY", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
            listOf("Encrypt", "Decrypt"), "CREATE_COMPLETE", true, true, "AWS_PAYMENT_CRYPTOGRAPHY", "4F713B")
        private val ecc = KeyRow("arn/ecc", "ECC_NIST_P256", "ASYMMETRIC_KEY_PAIR", "TR31_K3_ASYMMETRIC_KEY_FOR_KEY_AGREEMENT",
            listOf("DeriveKey"), "CREATE_COMPLETE", true, true, "AWS_PAYMENT_CRYPTOGRAPHY", "6154CF")

        override suspend fun listKeys(): List<KeyRow> {
            if (fail) throw RuntimeException("boom")
            return listOf(aes, ecc) + created
        }

        override suspend fun getKeyDetail(keyArn: String): KeyDetail {
            val key = (listOf(aes, ecc) + created).firstOrNull { it.keyArn == keyArn } ?: aes
            return KeyDetail(key, """{"Key":{"KeyArn":"$keyArn"}}""")
        }

        override suspend fun createKey(form: CreateKeyForm): KeyDetail {
            if (failCreate) throw RuntimeException("create failed")
            created += newKey
            return KeyDetail(newKey, """{"Key":{"KeyArn":"arn/new"}}""")
        }

        override suspend fun importClearKey(request: com.paymentcryptography.shared.ImportClearKeyRequest): String {
            if (failCreate) throw RuntimeException("import failed")
            created += newKey
            return "arn/new"
        }

        override suspend fun keyLifecycle(operation: String, keyArn: String): KeyDetail {
            val enabled = operation != "StopKeyUsage"
            return KeyDetail(aes.copy(enabled = enabled), """{"Key":{"KeyArn":"$keyArn"}}""")
        }

        private val aliases = mutableMapOf<String, MutableList<String>>()
        private val tags = mutableMapOf<String, MutableMap<String, String>>()
        override suspend fun keyAliases(keyArn: String): List<String> = aliases[keyArn].orEmpty()
        override suspend fun createAlias(alias: String, keyArn: String) { aliases.getOrPut(keyArn) { mutableListOf() }.add(alias) }
        override suspend fun deleteAlias(alias: String) { aliases.values.forEach { it.remove(alias) } }
        override suspend fun keyTags(keyArn: String): Map<String, String> = tags[keyArn].orEmpty()
        override suspend fun tagKey(keyArn: String, key: String, value: String) { tags.getOrPut(keyArn) { mutableMapOf() }[key] = value }
        override suspend fun untagKey(keyArn: String, key: String) { tags[keyArn]?.remove(key) }

        override suspend fun clearKeyMaterial(keyIdentifier: String, reveal: Boolean): ClearKeyMaterial {
            val raw = "00112233445566778899AABBCCDDEEFF"
            return ClearKeyMaterial(
                keyArn = keyIdentifier, keyAlgorithm = "AES_128", keyClass = "SYMMETRIC_KEY",
                keyUsage = "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", keyCheckValue = "4F713B",
                keyCheckValueAlgorithm = "CMAC", exportable = true, origin = "AWS_PAYMENT_CRYPTOGRAPHY",
                clearKey = sensitive("Clear key material", raw, reveal),
                wrappedKey = sensitive("Wrapped at rest", "AABBCC", reveal),
                revealed = reveal,
            )
        }

        private fun sensitive(label: String, raw: String, reveal: Boolean) = SensitiveValue(
            label = label, rawValue = if (reveal) raw else "", maskedValue = "<masked: ${raw.length / 2} bytes>",
            sensitivity = Sensitivity.SECRET_KEY_MATERIAL, byteLength = raw.length / 2, fingerprint = "ABC", productionExplanation = "hidden",
        )

        override suspend fun fetchStatus(): EmulatorStatus = error("unused")
        override suspend fun fetchCapabilities(): List<EmulatorCapability> = error("unused")
        override suspend fun fetchKeyCount(): Int = error("unused")
        override suspend fun fetchRequests(): List<RequestLogSummary> = error("unused")
        override suspend fun fetchRequest(requestId: String, reveal: Boolean): RequestLogDetail = error("unused")
        override suspend fun clearRequests() = error("unused")
        override fun close() = Unit
    }
}
