package com.paymentcryptography.ui

import com.paymentcryptography.shared.EmulatorCapability
import com.paymentcryptography.shared.EmulatorStatus
import com.paymentcryptography.shared.RequestLogDetail
import com.paymentcryptography.shared.RequestLogSummary
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class OperationsControllerTest {

    @Test
    fun `encrypt builds a key-path call with symmetric attributes`() = runBlocking {
        val gateway = RecordingGateway()
        val controller = OperationsController(gateway)
        controller.run(OperationInputs(keyArn = "arn/dek", mode = "CBC", iv = "0102030405060708090A0B0C0D0E0F10", data = "00112233445566778899AABBCCDDEEFF"))

        assertEquals(DataOperationCall.KeyPath("arn/dek", "encrypt"), gateway.lastCall)
        assertTrue(gateway.lastJson!!.contains("\"PlainText\":\"00112233445566778899AABBCCDDEEFF\""))
        assertTrue(gateway.lastJson!!.contains("\"Mode\":\"CBC\""))
        assertTrue(gateway.lastJson!!.contains("\"InitializationVector\":\"0102030405060708090A0B0C0D0E0F10\""))
        assertEquals("CipherText", gateway.lastPrimaryField)
        assertEquals("DEADBEEF", controller.state.value.result!!.primaryValue)
    }

    @Test
    fun `generate mac builds a mac path with algorithm and length`() = runBlocking {
        val gateway = RecordingGateway()
        val controller = OperationsController(gateway)
        controller.setOperation(LabOperation.GENERATE_MAC)
        controller.run(OperationInputs(keyArn = "arn/mac", data = "AABBCCDD", macAlgorithm = "CMAC", macLength = "8"))

        assertEquals(DataOperationCall.Path("/mac/generate"), gateway.lastCall)
        assertTrue(gateway.lastJson!!.contains("\"KeyIdentifier\":\"arn/mac\""))
        assertTrue(gateway.lastJson!!.contains("\"Algorithm\":\"CMAC\""))
        assertTrue(gateway.lastJson!!.contains("\"MacLength\":8"))
    }

    @Test
    fun `reencrypt includes outgoing key and both attribute sets`() = runBlocking {
        val gateway = RecordingGateway()
        val controller = OperationsController(gateway)
        controller.setOperation(LabOperation.REENCRYPT)
        controller.run(OperationInputs(keyArn = "arn/a", outgoingKeyArn = "arn/b", mode = "ECB", outgoingMode = "CBC", data = "0011223344556677"))

        assertEquals(DataOperationCall.KeyPath("arn/a", "reencrypt"), gateway.lastCall)
        assertTrue(gateway.lastJson!!.contains("\"OutgoingKeyIdentifier\":\"arn/b\""))
        assertTrue(gateway.lastJson!!.contains("IncomingEncryptionAttributes"))
        assertTrue(gateway.lastJson!!.contains("OutgoingEncryptionAttributes"))
    }

    @Test
    fun `run fetches a masked trace and revealTrace re-fetches it revealed`() = runBlocking {
        val gateway = RecordingGateway()
        val controller = OperationsController(gateway)
        controller.run(OperationInputs(keyArn = "arn/dek", mode = "ECB", data = "00112233445566778899AABBCCDDEEFF"))

        val masked = controller.state.value.trace!!
        assertEquals("req-1", masked.requestId)
        assertFalse(masked.revealed)
        assertEquals("", masked.steps.single().inputs.single().rawValue)

        controller.revealTrace()
        val revealed = controller.state.value.trace!!
        assertTrue(revealed.revealed)
        assertEquals("AABBCC", revealed.steps.single().inputs.single().rawValue)
    }

    private class RecordingGateway : HsmGateway {
        var lastCall: DataOperationCall? = null
        var lastJson: String? = null
        var lastPrimaryField: String? = null

        override suspend fun runDataOperation(method: DataOperationCall, requestJson: String, primaryField: String, primaryLabel: String): OperationResult {
            lastCall = method
            lastJson = requestJson
            lastPrimaryField = primaryField
            return OperationResult("req-1", primaryLabel, if (primaryField.isEmpty()) "" else "DEADBEEF", requestJson, "{}", 200, null)
        }

        override suspend fun fetchCryptoTrace(requestId: String, reveal: Boolean): com.paymentcryptography.shared.CryptoTrace {
            val key = com.paymentcryptography.shared.SensitiveValue(
                label = "Clear key",
                rawValue = if (reveal) "AABBCC" else "",
                maskedValue = "<masked>",
                sensitivity = com.paymentcryptography.shared.Sensitivity.SECRET_KEY_MATERIAL,
                byteLength = 3,
                fingerprint = "",
                productionExplanation = "",
            )
            return com.paymentcryptography.shared.CryptoTrace(
                requestId = requestId,
                operation = "EncryptData",
                steps = listOf(
                    com.paymentcryptography.shared.CryptoTraceStep(1, "Encrypt", "", listOf(key), emptyList(), "", ""),
                ),
                revealed = reveal,
            )
        }

        override suspend fun listKeys(): List<KeyRow> = emptyList()
        override suspend fun fetchStatus(): EmulatorStatus = error("unused")
        override suspend fun fetchCapabilities(): List<EmulatorCapability> = error("unused")
        override suspend fun fetchKeyCount(): Int = error("unused")
        override suspend fun fetchRequests(): List<RequestLogSummary> = error("unused")
        override suspend fun fetchRequest(requestId: String, reveal: Boolean): RequestLogDetail = error("unused")
        override suspend fun clearRequests() = error("unused")
        override fun close() = Unit
    }
}
