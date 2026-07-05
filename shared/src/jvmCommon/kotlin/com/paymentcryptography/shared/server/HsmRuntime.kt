package com.paymentcryptography.shared.server

import com.paymentcryptography.shared.controlplane.ControlPlaneRouter
import com.paymentcryptography.shared.controlplane.ControlPlaneService
import com.paymentcryptography.shared.dataplane.DataPlaneService
import com.paymentcryptography.shared.dataplane.PinService
import com.paymentcryptography.shared.storage.HsmDatabase
import com.paymentcryptography.shared.storage.HsmKeyStore
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.security.SecureRandom
import java.util.Base64

fun createEmulatorAdminToken(): String {
    val bytes = ByteArray(24).also(SecureRandom()::nextBytes)
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
}

/** Owns one local emulator server and exposes the small lifecycle surface needed by app hosts. */
class HsmRuntime(
    database: HsmDatabase,
    keyStore: HsmKeyStore,
    val port: Int = HsmServer.DEFAULT_PORT,
    val adminToken: String = createEmulatorAdminToken(),
) : AutoCloseable {

    private val requestLogRepository = RequestLogRepository(database, keyStore)
    private val adminService = EmulatorAdminService(keyStore, database)
    private val cryptoTraceStore = CryptoTraceStore()
    private val server = HsmServer(
        controlPlane = ControlPlaneRouter(ControlPlaneService(database, keyStore)),
        dataPlane = DataPlaneService(keyStore),
        pinService = PinService(keyStore),
        port = port,
        adminToken = adminToken,
        requestLogRepository = requestLogRepository,
        adminService = adminService,
        cryptoTraceStore = cryptoTraceStore,
    )
    private val mutableRunning = MutableStateFlow(false)

    val isRunning: StateFlow<Boolean> = mutableRunning.asStateFlow()
    val baseUrl: String = "http://localhost:$port"

    fun start() {
        server.start()
        mutableRunning.value = true
    }

    fun stop() {
        server.stop()
        mutableRunning.value = false
    }

    override fun close() = stop()
}
