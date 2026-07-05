package com.paymentcryptography.ui

import com.paymentcryptography.shared.EmulatorCapability
import com.paymentcryptography.shared.EmulatorStatus
import com.paymentcryptography.shared.RequestClientType
import com.paymentcryptography.shared.RequestLogDetail
import com.paymentcryptography.shared.RequestLogSummary
import com.paymentcryptography.shared.RequestPlane
import com.paymentcryptography.shared.Sensitivity
import com.paymentcryptography.shared.SensitiveValue
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RequestLogControllerTest {

    @Test
    fun `controller preserves masked projection while revealing exact detail`() = runBlocking {
        val gateway = FakeRequestGateway()
        val controller = RequestLogController(gateway)

        controller.refresh()
        controller.select("request-1")
        assertFalse(controller.state.value.selected!!.revealed)
        assertEquals("<masked>", controller.state.value.selected!!.requestBody)

        controller.setSelectedReveal(true)
        assertTrue(controller.state.value.selected!!.revealed)
        assertEquals("raw-secret", controller.state.value.selected!!.requestBody)
        assertEquals("<masked>", controller.state.value.maskedSelected!!.requestBody)

        controller.setSelectedReveal(false)
        assertEquals("<masked>", controller.state.value.selected!!.requestBody)

        controller.clear()
        assertTrue(controller.state.value.requests.isEmpty())
        assertNull(controller.state.value.selected)
        assertTrue(gateway.cleared)
    }

    @Test
    fun `global sensitive state masks immediately and display omits raw value`() {
        val controller = SensitiveDisplayController()
        val value = SensitiveValue(
            label = "PlainText",
            rawValue = "raw-secret",
            maskedValue = "<masked>",
            sensitivity = Sensitivity.AUTHENTICATION_DATA,
            byteLength = 10,
            fingerprint = "ABC",
            productionExplanation = "Hidden in production.",
        )

        assertEquals("<masked>", displayedSensitiveValue(value, revealed = false))
        controller.revealAll()
        assertTrue(controller.state.value.revealAll)
        assertEquals("raw-secret", displayedSensitiveValue(value, revealed = true))
        controller.maskAll()
        assertFalse(controller.state.value.revealAll)
        assertEquals(1, controller.state.value.maskGeneration)
    }

    @Test
    fun `silent refresh keeps loading false and preserves data on failure`() = runBlocking {
        val gateway = FakeRequestGateway()
        val controller = RequestLogController(gateway)

        controller.refresh()
        assertEquals(1, controller.state.value.requests.size)

        // A silent poll failure must not clear data, raise an error, or flip loading.
        gateway.failRequests = true
        controller.refresh(silent = true)
        assertFalse(controller.state.value.loading)
        assertNull(controller.state.value.errorMessage)
        assertEquals(1, controller.state.value.requests.size)

        // A foreground refresh failure does surface an error.
        controller.refresh(silent = false)
        assertEquals("boom", controller.state.value.errorMessage)
    }

    private class FakeRequestGateway : HsmGateway {
        var cleared = false
        var failRequests = false

        override suspend fun fetchRequests(): List<RequestLogSummary> {
            if (failRequests) throw RuntimeException("boom")
            return listOf(SUMMARY)
        }

        override suspend fun fetchRequest(requestId: String, reveal: Boolean): RequestLogDetail = RequestLogDetail(
            summary = SUMMARY,
            requestBody = if (reveal) "raw-secret" else "<masked>",
            responseBody = if (reveal) "raw-response" else "<masked>",
            revealed = reveal,
        )

        override suspend fun clearRequests() {
            cleared = true
        }

        override suspend fun fetchStatus(): EmulatorStatus = error("Not used")
        override suspend fun fetchCapabilities(): List<EmulatorCapability> = error("Not used")
        override suspend fun fetchKeyCount(): Int = error("Not used")
        override fun close() = Unit
    }

    private companion object {
        val SUMMARY = RequestLogSummary(
            requestId = "request-1",
            timestampMillis = 1,
            plane = RequestPlane.CONTROL,
            operation = "ListKeys",
            method = "POST",
            path = "/",
            statusCode = 200,
            durationMillis = 2,
            clientType = RequestClientType.UI,
        )
    }
}
