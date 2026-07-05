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
    fun `lifecycle stop updates selected detail`() = runBlocking {
        val controller = KeysController(FakeKeyGateway())
        controller.select("arn/aes")
        assertTrue(controller.state.value.detail!!.key.enabled)
        controller.lifecycle("StopKeyUsage")
        assertFalse(controller.state.value.detail!!.key.enabled)
    }

    private class FakeKeyGateway : HsmGateway {
        var fail = false

        private val aes = KeyRow("arn/aes", "AES_128", "SYMMETRIC_KEY", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
            listOf("Encrypt", "Decrypt"), "CREATE_COMPLETE", true, true, "AWS_PAYMENT_CRYPTOGRAPHY", "4F713B")
        private val ecc = KeyRow("arn/ecc", "ECC_NIST_P256", "ASYMMETRIC_KEY_PAIR", "TR31_K3_ASYMMETRIC_KEY_FOR_KEY_AGREEMENT",
            listOf("DeriveKey"), "CREATE_COMPLETE", true, true, "AWS_PAYMENT_CRYPTOGRAPHY", "6154CF")

        override suspend fun listKeys(): List<KeyRow> {
            if (fail) throw RuntimeException("boom")
            return listOf(aes, ecc)
        }

        override suspend fun getKeyDetail(keyArn: String): KeyDetail {
            val key = if (keyArn == "arn/ecc") ecc else aes
            return KeyDetail(key, """{"Key":{"KeyArn":"$keyArn"}}""")
        }

        override suspend fun keyLifecycle(operation: String, keyArn: String): KeyDetail {
            val enabled = operation != "StopKeyUsage"
            return KeyDetail(aes.copy(enabled = enabled), """{"Key":{"KeyArn":"$keyArn"}}""")
        }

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
