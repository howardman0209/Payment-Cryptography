package com.paymentcryptography.ui

import com.paymentcryptography.shared.CapabilitySupport
import com.paymentcryptography.shared.EmulatorCapability
import com.paymentcryptography.shared.EmulatorStatus
import com.paymentcryptography.shared.RequestLogDetail
import com.paymentcryptography.shared.RequestLogSummary
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull

class OverviewControllerTest {

    @Test
    fun `refresh combines overview data from gateway`() = runBlocking {
        val capability = capability()
        val controller = OverviewController(
            FakeGateway(
                status = status(),
                capabilities = listOf(capability),
                keyCount = 3,
            )
        )

        controller.refresh()

        val state = controller.state.value
        assertFalse(state.loading)
        assertEquals(status(), state.status)
        assertEquals(listOf(capability), state.capabilities)
        assertEquals(3, state.keyCount)
        assertNull(state.errorMessage)
    }

    @Test
    fun `refresh exposes gateway failure without stale data`() = runBlocking {
        val controller = OverviewController(FakeGateway(failure = IllegalStateException("offline")))

        controller.refresh()

        assertEquals("offline", controller.state.value.errorMessage)
        assertNull(controller.state.value.status)
    }

    @Test
    fun `mark server stopped clears overview data`() = runBlocking {
        val controller = OverviewController(FakeGateway(status(), listOf(capability()), 2))
        controller.refresh()

        controller.markServerStopped()

        assertEquals("The local emulator server is stopped", controller.state.value.errorMessage)
        assertNull(controller.state.value.status)
        assertEquals(0, controller.state.value.keyCount)
    }

    private class FakeGateway(
        private val status: EmulatorStatus = status(),
        private val capabilities: List<EmulatorCapability> = emptyList(),
        private val keyCount: Int = 0,
        private val failure: Exception? = null,
    ) : HsmGateway {
        override suspend fun fetchStatus(): EmulatorStatus = result(status)
        override suspend fun fetchCapabilities(): List<EmulatorCapability> = result(capabilities)
        override suspend fun fetchKeyCount(): Int = result(keyCount)
        override suspend fun fetchRequests(): List<RequestLogSummary> = emptyList()
        override suspend fun fetchRequest(requestId: String, reveal: Boolean): RequestLogDetail =
            error("Not used by overview tests")
        override suspend fun clearRequests() = Unit
        override fun close() = Unit

        private fun <T> result(value: T): T {
            failure?.let { throw it }
            return value
        }
    }

    private companion object {
        fun status() = EmulatorStatus(
            running = true,
            serviceName = "Payment Cryptography",
            platform = "JVM",
            port = 8080,
            securityProvider = "BC",
            aesZeroKeyKcv = "C6A13B",
        )

        fun capability() = EmulatorCapability(
            id = "control-plane",
            title = "Key management",
            area = "Control plane",
            support = CapabilitySupport.SUPPORTED,
            summary = "Manage payment cryptographic keys.",
            operations = listOf("CreateKey", "ListKeys"),
        )
    }
}
